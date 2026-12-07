"""Trust Engine — freshness, staleness and attribute reconciliation."""
from __future__ import annotations

from datetime import datetime, timezone

from recongraph.config import settings
from recongraph.core.schema import Confidence


def is_stale(last_seen: datetime, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    return (now - last_seen).total_seconds() > settings.staleness_seconds


def is_hypothesis(confidence: float) -> bool:
    return confidence < settings.hypothesis_threshold


def merge_attributes(
    existing: dict, incoming: dict, incoming_conf: float, existing_conf: float
) -> tuple[dict, list[dict]]:
    """Merge incoming attributes into existing.

    Returns (merged, conflicts). A conflict is a key whose value changed; the
    higher-confidence value wins but the loser is recorded for audit/resolution.
    """
    merged = dict(existing or {})
    conflicts: list[dict] = []
    for key, new_val in (incoming or {}).items():
        if key.startswith("_"):
            continue
        if key not in merged or merged[key] in (None, "", [], {}):
            merged[key] = new_val
            continue
        if merged[key] == new_val:
            continue
        # genuine disagreement
        conflicts.append(
            {"key": key, "existing": merged[key], "incoming": new_val,
             "existing_conf": existing_conf, "incoming_conf": incoming_conf}
        )
        if incoming_conf > existing_conf:
            merged[key] = new_val
    return merged, conflicts
