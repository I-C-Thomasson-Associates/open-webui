"""Fork: how outlet filter changes are saved (fork change 33).

Upstream stored the pre-filter text in ``originalContent``. Redaction filters
(sobe-ai-tools Secret Redaction) would then keep each secret beside its
``[REDACTED]`` version, so this update never includes it.
"""

from typing import Any


def outlet_message_update(message: dict[str, Any], output_changed: Any) -> dict[str, Any]:
    """Message fields to save after an outlet filter changed ``message``; the caller adds ``content``."""
    return {'output': message['output']} if output_changed else {}
