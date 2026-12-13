"""Deterministic violation classification taxonomy for compositional & budget security events."""

from __future__ import annotations

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ENFORCEMENT_RANK = {
    "ALLOW": 0,
    "REQUIRE_APPROVAL": 1,
    "DENY": 2,
    "PAUSE_TASK": 3,
    "QUARANTINE_AGENT": 4,
}


def pick_strictest_enforcement(actions: list[str]) -> str:
    if not actions:
        return "ALLOW"
    return max(actions, key=lambda a: ENFORCEMENT_RANK.get(a.upper(), 2))


def pick_highest_severity(severities: list[str]) -> str:
    if not severities:
        return "LOW"
    return max(severities, key=lambda s: SEVERITY_RANK.get(s.upper(), 1))
