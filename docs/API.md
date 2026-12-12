# AegisMesh Control Plane REST API (`/api/v1`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Service health, DB connectivity, active policy version, audit chain status |
| `POST` | `/api/v1/auth/bootstrap` | Initialize local demo organization, principal user, and default policy |
| `POST` | `/api/v1/agents` | Register agent with Ed25519 public key (or auto-generate keypair) |
| `GET` | `/api/v1/agents` | List agents scoped to `organization_id` |
| `GET` | `/api/v1/agents/{agent_id}` | Inspect agent public key and issued capabilities |
| `POST` | `/api/v1/agents/{agent_id}/revoke` | Revoke compromised agent, cascade capability revocation, emit alert |
| `POST` | `/api/v1/tasks` | Create principal-owned task |
| `GET` | `/api/v1/tasks` | List tasks scoped to `organization_id` |
| `GET` | `/api/v1/tasks/{task_id}` | Retrieve task details |
| `POST` | `/api/v1/delegations` | Create parent-child delegation with 5-invariant attenuation checks |
| `GET` | `/api/v1/delegations` | List active and rejected delegations |
| `POST` | `/api/v1/authorize` | Standalone deterministic policy decision evaluation |
| `GET` | `/api/v1/authorize/decisions` | Query append-only policy decisions |
| `POST` | `/api/v1/executions` | Execute guarded action, capture before/after SHA-256 state hashes, record effect |
| `GET` | `/api/v1/executions` | Query append-only execution events |
| `POST` | `/api/v1/effects` | Record external effect verification record |
| `GET` | `/api/v1/effects` | Query verified before/after resource state deltas |
| `POST` | `/api/v1/provenance` | Append DEAG provenance edge |
| `GET` | `/api/v1/provenance/{task_id}` | Retrieve React Flow formatted DEAG nodes, edges, and raw lineage |
| `GET` | `/api/v1/audit` | Query append-only decisions, executions, effects, provenance |
| `GET` | `/api/v1/audit/verify-integrity` | Recompute and verify SHA-256 hash chain across all append-only tables |
| `POST` | `/api/v1/policies` | Create new policy version |
| `GET` | `/api/v1/policies` | List policy versions |
| `POST` | `/api/v1/policies/{policy_id}/activate` | Activate specific policy version |
| `POST` | `/api/v1/policies/simulate` | Dry-run evaluate policy rules without side effects |
| `GET` | `/api/v1/alerts` | List security alerts (with severity/status filters) |
| `PATCH` | `/api/v1/alerts/{alert_id}` | Update alert triage status |
| `POST` | `/api/v1/experiments` | Launch 5-baseline comparative benchmark suite |
| `POST` | `/api/v1/experiments/simulate-scenario` | Run live 4-agent Attack Lab scenario |
| `GET` | `/api/v1/experiments` | List persisted experiment runs and metrics |
| `GET` | `/api/v1/experiments/{experiment_id}` | Retrieve single experiment metrics |
| `POST` | `/api/v1/analytics/train-baseline` | Train CPU Isolation Forest / Random Forest anomaly models |
| `GET` | `/api/v1/analytics/anomalies` | Inspect anomaly scores, metrics, and feature importances |
