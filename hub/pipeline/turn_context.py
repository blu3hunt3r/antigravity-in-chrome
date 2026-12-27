"""Active chat turn-id lookup for telemetry attribution."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from hub.server import HubState


def _resolve_active_turn_id(state: HubState, source_key: str) -> str | None:
    """Resolve the active chat turn_id for telemetry attribution via `RunnerManager`."""
    runners = getattr(state, "runners", None)
    if runners is not None:
        return runners.active_turn_id_for_source(source_key)
    return None
