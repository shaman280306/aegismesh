"""In-process OpenTelemetry-compatible trace span collector and Prometheus metrics exporter."""

from collections import deque
from datetime import datetime, timezone
import secrets
import threading
from typing import Any


class TelemetryCollector:
    """Bounded in-process span & counter collector with zero external broker overhead."""

    def __init__(self, max_spans: int = 500):
        self._lock = threading.Lock()
        self._spans: deque[dict[str, Any]] = deque(maxlen=max_spans)
        self._authz_counts: dict[str, int] = {"ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}
        self._latencies_ms: deque[float] = deque(maxlen=2000)

    def reset(self) -> None:
        with self._lock:
            self._spans.clear()
            self._authz_counts = {"ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}
            self._latencies_ms.clear()

    def record_span(
        self,
        operation: str,
        decision: str,
        total_ms: float,
        stage_latencies_ms: dict[str, float],
        attributes: dict[str, Any] | None = None,
        trace_id: str | None = None,
        parent_span_id: str | None = None,
    ) -> dict[str, Any]:
        span = {
            "trace_id": trace_id or secrets.token_hex(16),
            "span_id": secrets.token_hex(8),
            "parent_span_id": parent_span_id,
            "operation": operation,
            "decision": decision,
            "total_ms": round(float(total_ms), 4),
            "stage_latencies_ms": {k: round(float(v), 4) for k, v in stage_latencies_ms.items()},
            "attributes": attributes or {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock:
            self._spans.appendleft(span)
            self._authz_counts[decision] = self._authz_counts.get(decision, 0) + 1
            self._latencies_ms.append(float(total_ms))
        return span

    def get_recent_spans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._spans)[:limit]

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            spans = list(self._spans)
            counts = dict(self._authz_counts)
            lats = list(self._latencies_ms)

        stage_totals: dict[str, list[float]] = {}
        for s in spans:
            for k, v in s["stage_latencies_ms"].items():
                stage_totals.setdefault(k, []).append(v)

        avg_stages = {k: round(sum(vals) / len(vals), 4) for k, vals in stage_totals.items() if vals}
        return {
            "span_count": len(spans),
            "decision_counts": counts,
            "avg_total_ms": round(sum(lats) / len(lats), 4) if lats else 0.0,
            "avg_stage_latencies_ms": avg_stages,
            "recent_spans": spans[:20],
        }

    def render_prometheus(self, audit_chain_valid: bool = True, db_counts: dict[str, int] | None = None) -> str:
        with self._lock:
            counts = dict(self._authz_counts)
            lats = list(self._latencies_ms)

        # Combine in-memory counter with DB baseline if provided
        if db_counts:
            for k, v in db_counts.items():
                counts[k] = max(counts.get(k, 0), v)

        buckets = [1.0, 5.0, 10.0, 25.0, 50.0, 100.0]
        lines = [
            "# HELP aegismesh_authorizations_total Total deterministic policy evaluations by decision",
            "# TYPE aegismesh_authorizations_total counter",
        ]
        for dec in ("ALLOW", "DENY", "REQUIRE_APPROVAL"):
            lines.append(f'aegismesh_authorizations_total{{decision="{dec}"}} {counts.get(dec, 0)}')

        lines.extend(
            [
                "# HELP aegismesh_blocks_total Total blocked unauthorized actions",
                "# TYPE aegismesh_blocks_total counter",
                f"aegismesh_blocks_total {counts.get('DENY', 0)}",
                "# HELP aegismesh_authz_latency_ms Authorization evaluation latency histogram in ms",
                "# TYPE aegismesh_authz_latency_ms histogram",
            ]
        )
        for b in buckets:
            cnt = sum(1 for x in lats if x <= b)
            lines.append(f'aegismesh_authz_latency_ms_bucket{{le="{b}"}} {cnt}')
        lines.append(f'aegismesh_authz_latency_ms_bucket{{le="+Inf"}} {len(lats)}')
        lines.append(f"aegismesh_authz_latency_ms_sum {round(sum(lats), 4)}")
        lines.append(f"aegismesh_authz_latency_ms_count {len(lats)}")
        lines.extend(
            [
                "# HELP aegismesh_audit_chain_valid Whether SHA-256 append-only audit chain verified intact (1=valid, 0=tampered)",
                "# TYPE aegismesh_audit_chain_valid gauge",
                f"aegismesh_audit_chain_valid {1 if audit_chain_valid else 0}",
            ]
        )
        return "\n".join(lines) + "\n"


_TELEMETRY = TelemetryCollector()


def get_telemetry() -> TelemetryCollector:
    return _TELEMETRY
