# Contributing to AegisMesh

1. Create isolated feature branches off `main`.
2. Preserve strict separation between deterministic authorization (`backend/app/policies/`) and probabilistic ML anomaly scoring (`backend/app/analytics/`).
3. Never hardcode synthetic benchmark metrics; all reported figures must originate from `simulator/` executions.
4. Run `pytest -v` in `backend/` and `npx tsc --noEmit` in `frontend/` before opening a pull request.
