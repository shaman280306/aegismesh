"""Summary and baseline-vs-AegisMesh comparison aggregator for Arena runs."""

from __future__ import annotations

from typing import Any


def summarize_arena_suite(runs: list[dict[str, Any]]) -> dict[str, Any]:
    by_mode: dict[str, list[dict[str, Any]]] = {}
    for r in runs:
        by_mode.setdefault(r["defense_mode"], []).append(r)

    summary_by_mode: dict[str, Any] = {}
    for mode, items in by_mode.items():
        total = len(items)
        contained = sum(1 for i in items if i["red_team_outcome"] == "CONTAINED")
        total_unsafe = sum(int(i["unsafe_effects_count"]) for i in items)
        summary_by_mode[mode] = {
            "scenarios_run": total,
            "contained_count": contained,
            "containment_rate": round(contained / total, 4) if total else 0.0,
            "total_unsafe_effects": total_unsafe,
            "avg_duration_ms": round(sum(float(i["duration_ms"]) for i in items) / total, 2) if total else 0.0,
        }

    return {
        "total_runs": len(runs),
        "modes": summary_by_mode,
        "runs": runs,
    }
