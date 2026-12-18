"""Re-authorization for long voice calls.

Access tokens rotate faster than a call lasts, and the call keeps its handshake token.
Human session tokens are re-checked against the session (row, stamp, deadline, MFA)
without their short exp; machine tokens keep their own expiry.
"""

import asyncio

import jwt
from fastapi import HTTPException

from open_webui.utils.auth import ALGORITHM, SESSION_SECRET, decode_token, get_token_user, is_verified_user


async def get_call_user(token, *, via_cookie=False):
    try:
        claims = jwt.decode(token, SESSION_SECRET, algorithms=[ALGORITHM], options={'verify_exp': False})
    except jwt.PyJWTError:
        return None
    if claims.get('typ', 'session') != 'session':
        claims = decode_token(token)
    if not claims or 'id' not in claims:
        return None
    try:
        user = await get_token_user(claims, via_cookie=via_cookie)
    except HTTPException as exc:
        if exc.status_code != 503:
            raise
        await asyncio.sleep(5)  # A brief database outage must not end every live call.
        user = await get_token_user(claims, via_cookie=via_cookie)
    return user if is_verified_user(user) else None
