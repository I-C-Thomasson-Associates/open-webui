import pytest

from open_webui.ext import version_updates


class _Response:
    def __init__(self, data):
        self.data = data

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False

    def raise_for_status(self):
        pass

    async def json(self):
        return self.data


class _Session:
    calls = []

    def __init__(self, **_):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False

    def get(self, url, **_):
        self.calls.append(url)
        return _Response({'tag_name': 'v0.14.1', 'published_at': '2026-12-17T09:10:47Z', 'body': 'notes'})


@pytest.mark.asyncio
async def test_latest_release_reads_github_once_per_cache_window(monkeypatch):
    monkeypatch.setattr(version_updates.aiohttp, 'ClientSession', _Session)
    monkeypatch.setattr(version_updates, '_cache', None)
    _Session.calls = []

    first = await version_updates.get_latest_release()
    second = await version_updates.get_latest_release()

    assert first == second == {'latest': '0.14.1', 'released_at': '2026-12-17T09:10:47Z', 'notes': 'notes'}
    assert _Session.calls == [version_updates.LATEST_RELEASE_URL]

    monkeypatch.setattr(version_updates, '_cache', (version_updates._cache[0] - version_updates.CACHE_SECONDS, first))
    await version_updates.get_latest_release()
    assert len(_Session.calls) == 2
