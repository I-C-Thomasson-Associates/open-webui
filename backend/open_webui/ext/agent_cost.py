"""Fork: session cost for coding-agent chats (fork change 35).

Agent models skip filters, so cost is added where each harness reports usage. Harnesses report cost
differently: Pi answers ``get_session_stats`` with the session total, and ACP agents (opencode and
others) push ``usage_update`` with a cumulative ``cost``. Claude Code and Codex are not wired: Codex
reports no cost, and Claude Code's ``total_cost_usd`` scope across resumed processes is unverified.
"""

from collections.abc import Awaitable, Callable
from typing import Any


def with_session_cost(
    usage: dict[str, Any] | None,
    session_cost: float | None,
    previous_cost: float | None = None,
    currency: str = 'USD',
    context_percent: float | None = None,
) -> dict[str, Any] | None:
    """Usage with ``session_cost`` (whole chat) and, when the start-of-turn total is known, ``turn_cost``."""
    if not _number(session_cost):
        return usage
    usage = {**(usage or {}), 'session_cost': round(session_cost, 4), 'currency': currency}
    if _number(previous_cost):
        # Not ``cost``: salasobrien_cost.resolve_cost treats usage['cost'] as the analytics cost of record.
        usage['turn_cost'] = round(max(session_cost - previous_cost, 0), 4)
    if _number(context_percent):
        usage['context_percent'] = round(context_percent)
    return usage


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


async def pi_session_stats(request: Callable[..., Awaitable[dict]]) -> dict:
    """Pi's session totals, or {} when the Pi build lacks the command; cost must never fail a turn."""
    try:
        return await request('get_session_stats')
    except Exception:  # unsupported command, Pi exiting, or timeout; CancelledError still propagates
        return {}


def pi_usage(usage: dict[str, Any] | None, before: Any, after: Any) -> dict[str, Any] | None:
    before, after = (x if isinstance(x, dict) else {} for x in (before, after))
    context = after.get('contextUsage')
    return with_session_cost(
        usage,
        after.get('cost'),
        before.get('cost'),
        context_percent=context.get('percent') if isinstance(context, dict) else None,
    )


def acp_cost(update: dict[str, Any]) -> tuple[float, str] | None:
    """The cumulative session cost an ACP ``usage_update`` carries, if any."""
    cost = update.get('cost') if update.get('sessionUpdate') == 'usage_update' else None
    if isinstance(cost, dict) and isinstance(cost.get('amount'), (int, float)):
        return float(cost['amount']), str(cost.get('currency') or 'USD')
    return None


def acp_usage(usage: dict[str, Any] | None, cost: tuple[float, str] | None) -> dict[str, Any] | None:
    return with_session_cost(usage, cost[0], currency=cost[1]) if cost else usage
