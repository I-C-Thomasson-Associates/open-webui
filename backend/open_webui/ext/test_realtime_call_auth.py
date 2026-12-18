"""Offline tests for voice-call re-authorization."""

# ruff: noqa: E402, I001 - environment isolation must precede application imports

import asyncio
import os
import tempfile
import time
from types import SimpleNamespace

_ISOLATED = tempfile.TemporaryDirectory(prefix='call-auth-test-')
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

import jwt
import pytest

from open_webui.ext import realtime_call_auth
from open_webui.utils.auth import ALGORITHM, SESSION_SECRET

USER = SimpleNamespace(id='u1', role='user')
EXPIRED = int(time.time()) - 60


def token(**claims):
    return jwt.encode({'id': 'u1', 'sid': 's1', **claims}, SESSION_SECRET, algorithm=ALGORITHM)


@pytest.fixture
def seen(monkeypatch):
    calls = []

    async def get_token_user(claims, via_cookie=False):
        calls.append(claims)
        return USER

    monkeypatch.setattr(realtime_call_auth, 'get_token_user', get_token_user)
    monkeypatch.setattr(realtime_call_auth, 'is_verified_user', lambda user: user is not None)
    return calls


def call(value):
    return asyncio.run(realtime_call_auth.get_call_user(value))


def test_expired_session_token_is_rechecked_against_the_session(seen):
    assert call(token(typ='session', exp=EXPIRED)) is USER
    assert seen[0]['sid'] == 's1'


def test_expired_machine_token_is_rejected(seen):
    assert call(token(typ='automation', exp=EXPIRED)) is None
    assert not seen


def test_forged_token_is_rejected(seen):
    assert call(jwt.encode({'id': 'u1', 'typ': 'session'}, 'wrong', algorithm=ALGORITHM)) is None
    assert not seen


def test_transient_database_error_is_retried_once(monkeypatch):
    from fastapi import HTTPException

    calls = []

    async def get_token_user(claims, via_cookie=False):
        calls.append(1)
        if len(calls) == 1:
            raise HTTPException(status_code=503)
        return USER

    async def no_sleep(_):
        pass

    monkeypatch.setattr(realtime_call_auth, 'get_token_user', get_token_user)
    monkeypatch.setattr(realtime_call_auth, 'is_verified_user', lambda user: user is not None)
    monkeypatch.setattr(realtime_call_auth.asyncio, 'sleep', no_sleep)
    assert call(token(typ='session', exp=EXPIRED)) is USER
    assert len(calls) == 2
