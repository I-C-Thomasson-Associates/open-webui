"""Fork: newest upstream release, read from GitHub releases.

update.openwebui.com (upstream's source since 0.14.0) lagged new releases, so
"Check for updates" said we were current. The GitHub API allows 60
unauthenticated requests per hour per IP, so each process caches a success.
"""

import time

import aiohttp

from open_webui.env import AIOHTTP_CLIENT_SESSION_SSL, VERSION

LATEST_RELEASE_URL = 'https://api.github.com/repos/open-webui/open-webui/releases/latest'
CACHE_SECONDS = 3600

_cache: tuple[float, dict] | None = None


async def get_latest_release() -> dict:
    """{'latest', 'released_at', 'notes'} for the newest release. Raises if GitHub can't be reached."""
    global _cache
    if _cache and time.monotonic() - _cache[0] < CACHE_SECONDS:
        return _cache[1]

    timeout = aiohttp.ClientTimeout(total=1)
    async with aiohttp.ClientSession(timeout=timeout, trust_env=True) as session:
        async with session.get(
            LATEST_RELEASE_URL,
            headers={'User-Agent': f'open-webui/{VERSION}'},
            ssl=AIOHTTP_CLIENT_SESSION_SSL,
        ) as response:
            response.raise_for_status()
            data = await response.json()

    release = {
        'latest': data['tag_name'].removeprefix('v'),
        'released_at': data.get('published_at'),
        # The changelog, so admins can tell when an update fixes a vulnerability.
        'notes': data.get('body') or '',
    }
    _cache = (time.monotonic(), release)
    return release
