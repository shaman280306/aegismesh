"""CPU-first behavioral ML anomaly detection pipeline (Isolation Forest + Random Forest).

STRICT SEPARATION RULE:
The ML engine NEVER grants or overrides access control decisions.
It consumes behavioral telemetry features to rank anomalies and prioritize analyst alerts.
"""

from collections import Counter
import math
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sqlalchemy.orm import Session

from app.database.models import (
    Agent,
    Capability,
    Delegation,
    PolicyDecision,
    ProvenanceEvent,
    SecurityAlert,
    Task,
)

FEATURE_NAMES = [
    "tool_call_rate_per_min",
    "denied_action_ratio",
    "delegation_chain_depth",
    "capability_scope_utilization",
    "untrusted_provenance_ratio",
    "unique_resource_entropy",
    "inter_agent_fanout",
    "temporal_burst_zscore",
]


def _shannon_entropy(items: list[str]) -> float:
    if not items:
        return 0.0
    counts = Counter(items)
    total = len(items)
    return float(-sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0))


def extract_behavioral_feature_windows(db: Session, organization_id: str) -> list[dict[str, Any]]:
    """Extract the 8 behavioral telemetry features per (task_id, agent_id) window from DB."""
    tasks = db.query(Task).filter(Task.organization_id == organization_id).all()
    if not tasks:
        return []

    agents_map = {
        a.id: a for a in db.query(Agent).filter(Agent.organization_id == organization_id).all()
    }
    decisions_all = db.query(PolicyDecision).filter(PolicyDecision.organization_id == organization_id).all()
    prov_all = db.query(ProvenanceEvent).filter(ProvenanceEvent.organization_id == organization_id).all()
    delegations_all = db.query(Delegation).filter(Delegation.organization_id == organization_id).all()
    caps_all = db.query(Capability).filter(Capability.organization_id == organization_id).all()

    dec_by_ta: dict[tuple[str, str], list[PolicyDecision]] = {}
    for d in decisions_all:
        dec_by_ta.setdefault((d.task_id, d.principal_agent_id), []).append(d)

    prov_by_task: dict[str, list[ProvenanceEvent]] = {}
    for p in prov_all:
        prov_by_task.setdefault(p.task_id, []).append(p)

    del_by_task: dict[str, list[Delegation]] = {}
    for dl in delegations_all:
        del_by_task.setdefault(dl.task_id, []).append(dl)

    caps_by_ta: dict[tuple[str, str], list[Capability]] = {}
    for c in caps_all:
        caps_by_ta.setdefault((c.task_id, c.subject_agent_id), []).append(c)

    # Global tool call rate stats across windows for temporal burst z-score
    raw_windows: list[dict[str, Any]] = []
    rates: list[float] = []

    for task in tasks:
        task_provs = prov_by_task.get(task.id, [])
        task_dels = del_by_task.get(task.id, [])
        task_agents = {aid for (tid, aid) in dec_by_ta.keys() if tid == task.id}

        # Delegation depth map in this task
        parent_map = {dl.child_agent_id: dl.parent_delegation_id for dl in task_dels if dl.status == "ACTIVE"}

        for agent_id in task_agents:
            decs = sorted(dec_by_ta[(task.id, agent_id)], key=lambda x: x.created_at)
            if not decs:
                continue
            span_sec = max(1.0, (decs[-1].created_at - decs[0].created_at).total_seconds())
            rate_per_min = (len(decs) / span_sec) * 60.0
            rates.append(rate_per_min)

            denied_cnt = sum(1 for d in decs if d.decision == "DENY")
            denied_ratio = denied_cnt / len(decs)

            depth = 2 if parent_map.get(agent_id) else 1

            agent_caps = caps_by_ta.get((task.id, agent_id), [])
            max_uses_total = sum(c.max_uses for c in agent_caps) or 1
            uses_total = sum(c.uses_count for c in agent_caps)
            cap_util = min(1.0, uses_total / max_uses_total)

            agent_provs = [p for p in task_provs if p.destination_agent_id == agent_id]
            untrusted_cnt = sum(
                1 for p in agent_provs if p.integrity_label in ("UNTRUSTED_EXTERNAL", "TAINTED_INJECTION")
            )
            untrusted_ratio = untrusted_cnt / len(agent_provs) if agent_provs else 0.0

            entropy = _shannon_entropy([d.resource for d in decs])
            fanout = len({d.child_agent_id for d in task_dels if d.parent_agent_id == agent_id})

            # Ground-truth label derived strictly from actual task status / policy denials (for offline eval only)
            has_taint = any(p.integrity_label == "TAINTED_INJECTION" for p in agent_provs) or (
                task.status == "COMPROMISED_CONTAINED"
            )
            is_anomalous = 1 if (denied_cnt > 0 or has_taint) else 0

            agent_obj = agents_map.get(agent_id)
            raw_windows.append(
                {
                    "task_id": task.id,
                    "task_title": task.title,
                    "agent_id": agent_id,
                    "agent_name": agent_obj.name if agent_obj else agent_id,
                    "label": is_anomalous,
                    "raw_rate": rate_per_min,
                    "features": {
                        "tool_call_rate_per_min": round(rate_per_min, 4),
                        "denied_action_ratio": round(denied_ratio, 4),
                        "delegation_chain_depth": float(depth),
                        "capability_scope_utilization": round(cap_util, 4),
                        "untrusted_provenance_ratio": round(untrusted_ratio, 4),
                        "unique_resource_entropy": round(entropy, 4),
                        "inter_agent_fanout": float(fanout),
                        "temporal_burst_zscore": 0.0,
                    },
                }
            )

    if rates:
        mean_r = float(np.mean(rates))
        std_r = float(np.std(rates)) or 1.0
        for w in raw_windows:
            w["features"]["temporal_burst_zscore"] = round((w["raw_rate"] - mean_r) / std_r, 4)

    return raw_windows


class BehavioralAnomalyService:
    _last_report: dict[str, Any] | None = None

    @classmethod
    def train_and_evaluate(cls, db: Session, organization_id: str) -> dict[str, Any]:
        windows = extract_behavioral_feature_windows(db, organization_id)
        if len(windows) < 4:
            return {
                "status": "INSUFFICIENT_DATA",
                "message": "Run at least 2 simulation scenarios or benchmarks before training anomaly baselines.",
                "window_count": len(windows),
                "feature_names": FEATURE_NAMES,
                "isolation_forest": None,
                "random_forest": None,
                "anomalies": [],
            }

        X = np.array([[w["features"][fn] for fn in FEATURE_NAMES] for w in windows], dtype=float)
        y = np.array([w["label"] for w in windows], dtype=int)

        # Group-aware split by task_id so zero task leakage occurs
        unique_tasks = sorted({w["task_id"] for w in windows})
        if len(unique_tasks) >= 4:
            train_tasks, test_tasks = train_test_split(unique_tasks, test_size=0.3, random_state=42)
            train_mask = np.array([w["task_id"] in set(train_tasks) for w in windows])
            test_mask = np.array([w["task_id"] in set(test_tasks) for w in windows])
        else:
            indices = np.arange(len(windows))
            train_idx, test_idx = train_test_split(indices, test_size=0.3, random_state=42)
            train_mask = np.zeros(len(windows), dtype=bool)
            train_mask[train_idx] = True
            test_mask = np.zeros(len(windows), dtype=bool)
            test_mask[test_idx] = True

        X_train, y_train = X[train_mask], y[train_mask]
        X_test, y_test = X[test_mask], y[test_mask]

        # 1. Unsupervised IsolationForest fit on benign training samples (or all train if none benign)
        benign_train = X_train[y_train == 0]
        if len(benign_train) >= 2:
            iso = IsolationForest(n_estimators=100, contamination=0.25, random_state=42)
            iso.fit(benign_train)
        else:
            iso = IsolationForest(n_estimators=100, contamination=0.25, random_state=42)
            iso.fit(X_train)

        # Convert decision_function to normalized 0..1 anomaly score (higher = more anomalous)
        raw_scores_all = -iso.decision_function(X)
        min_s, max_s = float(np.min(raw_scores_all)), float(np.max(raw_scores_all))
        denom = (max_s - min_s) if (max_s - min_s) > 1e-9 else 1.0
        norm_scores_all = (raw_scores_all - min_s) / denom

        iso_pred_test = (iso.predict(X_test) == -1).astype(int)
        iso_metrics = cls._compute_classification_metrics(y_test, iso_pred_test, -iso.decision_function(X_test))

        # 2. Supervised RandomForestClassifier when both classes are present in train & test
        rf_report: dict[str, Any] | None = None
        feature_importances: list[dict[str, Any]] = []
        if len(set(y_train.tolist())) >= 2:
            rf = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42)
            rf.fit(X_train, y_train)
            rf_pred = rf.predict(X_test)
            rf_prob = rf.predict_proba(X_test)[:, 1]
            rf_report = cls._compute_classification_metrics(y_test, rf_pred, rf_prob)
            feature_importances = [
                {"feature": fn, "importance": round(float(imp), 4)}
                for fn, imp in sorted(zip(FEATURE_NAMES, rf.feature_importances_), key=lambda kv: kv[1], reverse=True)
            ]
        else:
            # Variance-based explainability fallback if only one label class exists
            variances = np.var(X, axis=0)
            v_sum = float(np.sum(variances)) or 1.0
            feature_importances = [
                {"feature": fn, "importance": round(float(v / v_sum), 4)}
                for fn, v in sorted(zip(FEATURE_NAMES, variances), key=lambda kv: kv[1], reverse=True)
            ]

        scored_windows: list[dict[str, Any]] = []
        for idx, w in enumerate(windows):
            score = round(float(norm_scores_all[idx]), 4)
            is_flagged = bool(iso.predict(X[idx : idx + 1])[0] == -1)
            scored_windows.append(
                {
                    "task_id": w["task_id"],
                    "task_title": w["task_title"],
                    "agent_id": w["agent_id"],
                    "agent_name": w["agent_name"],
                    "anomaly_score": score,
                    "flagged_anomalous": is_flagged,
                    "observed_label": "ANOMALOUS" if w["label"] == 1 else "BENIGN",
                    "features": w["features"],
                }
            )

        scored_windows.sort(key=lambda r: r["anomaly_score"], reverse=True)

        # Annotate open alerts for matching task_id with ML anomaly score (strictly advisory)
        top_score_by_task: dict[str, float] = {}
        for sw in scored_windows:
            tid = sw["task_id"]
            top_score_by_task[tid] = max(top_score_by_task.get(tid, 0.0), sw["anomaly_score"])
        for alert in db.query(SecurityAlert).filter(SecurityAlert.organization_id == organization_id).all():
            if alert.task_id and alert.task_id in top_score_by_task:
                alert.ml_anomaly_score = top_score_by_task[alert.task_id]
        db.commit()

        report = {
            "status": "TRAINED",
            "model_note": "Advisory anomaly scoring only; ML never overrides deterministic PolicyEngine access control.",
            "window_count": len(windows),
            "train_size": int(len(X_train)),
            "test_size": int(len(X_test)),
            "feature_names": FEATURE_NAMES,
            "isolation_forest": iso_metrics,
            "random_forest": rf_report,
            "feature_importances": feature_importances,
            "anomalies": scored_windows[:50],
        }
        cls._last_report = report
        return report

    @staticmethod
    def _compute_classification_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray) -> dict[str, Any]:
        precision = float(precision_score(y_true, y_pred, zero_division=0))
        recall = float(recall_score(y_true, y_pred, zero_division=0))
        f1 = float(f1_score(y_true, y_pred, zero_division=0))

        negatives = y_true == 0
        fp = int(np.sum((y_pred == 1) & negatives))
        tn = int(np.sum((y_pred == 0) & negatives))
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

        roc_auc: float | None = None
        if len(set(y_true.tolist())) >= 2:
            roc_auc = round(float(roc_auc_score(y_true, y_score)), 4)

        return {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
            "roc_auc": roc_auc,
        }

    @classmethod
    def get_anomalies(cls, db: Session, organization_id: str) -> dict[str, Any]:
        if cls._last_report is not None:
            return cls._last_report
        return cls.train_and_evaluate(db, organization_id)
