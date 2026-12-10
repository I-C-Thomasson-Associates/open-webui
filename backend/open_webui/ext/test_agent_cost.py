import asyncio

from open_webui.ext.agent_cost import acp_cost, acp_usage, pi_session_stats, pi_usage, with_session_cost


def test_no_cost_leaves_usage_alone():
    assert with_session_cost({'total_tokens': 5}, None) == {'total_tokens': 5}
    assert with_session_cost(None, None) is None


def test_pi_turn_and_session_cost():
    usage = pi_usage({'total_tokens': 5}, {'cost': 0.10}, {'cost': 0.1234567, 'contextUsage': {'percent': 29.6}})
    assert usage == {
        'total_tokens': 5,
        'session_cost': 0.1235,
        'currency': 'USD',
        'turn_cost': 0.0235,
        'context_percent': 30,
    }


def test_pi_without_before_stats_has_session_cost_only():
    assert pi_usage(None, {}, {'cost': 0.5}) == {'session_cost': 0.5, 'currency': 'USD'}


def test_pi_stats_failure_never_raises():
    async def failing(_command):
        raise TimeoutError

    assert asyncio.run(pi_session_stats(failing)) == {}


def test_acp_usage_update_cost():
    update = {'sessionUpdate': 'usage_update', 'used': 1, 'size': 2, 'cost': {'amount': 0.012, 'currency': 'EUR'}}
    assert acp_cost(update) == (0.012, 'EUR')
    assert acp_cost({'sessionUpdate': 'usage_update', 'used': 1, 'size': 2}) is None
    assert acp_cost({'sessionUpdate': 'agent_message_chunk', 'cost': {'amount': 1}}) is None
    expected = {'total_tokens': 3, 'session_cost': 0.012, 'currency': 'EUR'}
    assert acp_usage({'total_tokens': 3}, (0.012, 'EUR')) == expected


def test_never_sets_analytics_cost_key():
    assert 'cost' not in pi_usage({}, {'cost': 0.1}, {'cost': 0.2})


def test_malformed_stats_are_ignored():
    assert pi_usage({'total_tokens': 1}, None, {'cost': 'x', 'contextUsage': 5}) == {'total_tokens': 1}
    assert pi_usage(None, {'cost': None}, {'cost': 0.2, 'contextUsage': {'percent': None}}) == {
        'session_cost': 0.2,
        'currency': 'USD',
    }
