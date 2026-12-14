# Contributing to AegisMesh

1. Create isolated feature branches off `main`.
2. Preserve strict separation between deterministic authorization (`backend/app/policies/`) and probabilistic ML anomaly scoring (`backend/app/analytics/`).
3. Enforce centralized authentication (`get_current_actor`, `require_role`, `require_scope`) and `assert_org_access` tenant isolation on every new control-plane route.
4. Never hardcode synthetic benchmark metrics, secrets, or personal workstation paths.
5. Verify changes before opening a pull request:
   - Backend: `cd backend && pytest -v`
   - Frontend: `cd frontend && npm install --legacy-peer-deps && npx tsc --noEmit && npm run build`
6. Report suspected vulnerabilities privately via GitHub Security Advisories as documented in [SECURITY.md](SECURITY.md).
