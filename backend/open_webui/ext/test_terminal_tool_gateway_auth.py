import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from open_webui.ext import terminal_tool_gateway as gateway

USER = SimpleNamespace(id='u', role='user', archived_at=None)
MACHINE = {'id': 'm1', 'enabled': True, 'config': {'open_webui_access': True}}


def request(auth_type='jwt'):
    state = SimpleNamespace(auth_type=auth_type, claims={'session_stamp': 'stamp', 'sid': 's1'})
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(redis=None)), state=state, headers={})


def setup(monkeypatch, machines=(MACHINE,), session_stamp='stamp', session=True, tether=True):
    config = {'webui.url': 'https://owui.example', 'machines.connections': list(machines), 'tether.enable': tether}
    monkeypatch.setattr(
        gateway.Config, 'get', AsyncMock(side_effect=lambda key, default=None: config.get(key, default))
    )
    row = SimpleNamespace(expires_at=int(time.time()) + 600, data={}) if session else None
    auth = SimpleNamespace(session_stamp=session_stamp)
    monkeypatch.setattr(gateway.Auths, 'get_auth_user_session', AsyncMock(return_value=(auth, USER, row)))
    monkeypatch.setattr(gateway.Auths, 'get_auth_by_id', AsyncMock(return_value=auth))
    monkeypatch.setattr(gateway, 'session_deadline', lambda row: row.expires_at)


async def validate(monkeypatch, terminal_id='m1', auth_type='jwt', **kwargs):
    setup(monkeypatch)
    headers = await gateway.build_terminal_tool_gateway_seed_headers(request(auth_type), USER, terminal_id, {}, MACHINE)
    setup(monkeypatch, **kwargs)
    req = request()
    req.headers = {'authorization': 'Bearer ' + headers[gateway.GATEWAY_TOKEN_HEADER]}
    return await gateway._validated_user_from_gateway_token(req)


@pytest.mark.asyncio
@pytest.mark.parametrize('terminal_id', ['m1', 'template:m1:t', 'tether:x'])
async def test_token_is_valid_while_machine_and_login_are(monkeypatch, terminal_id):
    user, payload = await validate(monkeypatch, terminal_id)
    assert user is USER and payload['sid'] == 's1' and payload['session_stamp'] == 'stamp'


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'terminal_id,change',
    [
        ('m1', {'machines': [{**MACHINE, 'enabled': False}]}),
        ('m1', {'machines': [{**MACHINE, 'config': {'open_webui_access': False}}]}),
        ('m1', {'machines': []}),  # Deleted.
        ('template:m1:t', {'machines': [{**MACHINE, 'enabled': False}]}),
        ('template:m1', {}),  # Malformed.
        ('tether:x', {'tether': False}),
        ('m1', {'session': False}),  # Signed out or revoked.
        ('m1', {'session_stamp': 'rotated'}),  # Password change or sign out everywhere.
    ],
)
async def test_token_ends_with_the_machine_or_login(monkeypatch, terminal_id, change):
    with pytest.raises(HTTPException) as error:
        await validate(monkeypatch, terminal_id, **change)
    assert error.value.status_code == 401


@pytest.mark.asyncio
async def test_api_key_token_follows_the_account_stamp(monkeypatch):
    user, payload = await validate(monkeypatch, auth_type='api_key')
    assert payload['sid'] is None and payload['session_stamp'] == 'stamp'
    with pytest.raises(HTTPException):
        await validate(monkeypatch, auth_type='api_key', session_stamp='rotated')
