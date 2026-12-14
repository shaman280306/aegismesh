# Reproducibility Guide (`REPRODUCIBILITY.md`)

All V6 verification artifacts, formal state-space counts, mutation kill scores, and conformance evaluations run deterministically on CPU with zero GPU, zero Docker containers, and zero paid external APIs.

## Environment Tested
- OS: Windows 11 / 10 (`Windows-10-10.0.26300-SP0`)
- Processor: 13th Gen Intel Core i7-13620H, 15.7 GB RAM
- Python: `3.11.9` (`backend/.venv`) with pinned `backend/requirements.txt` (including `hypothesis==6.122.3`)
- Node.js / npm: `v26.3.0` / `11.16.0`

## Exact Verification Commands

```powershell
# 1. Backend tests (V1-V7 regressions, property tests & security tests)
cd <REPO_ROOT>\backend
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\pytest.exe -v

# 2. Formal bounded explicit-state verification
cd <REPO_ROOT>
.\backend\.venv\Scripts\python.exe formal\model_checker.py
.\backend\.venv\Scripts\python.exe formal\v7\v7_model_checker.py

# 3. Empirical V6 research + 8-mutant AST mutation evaluation
.\backend\.venv\Scripts\python.exe research\v6_assurance_eval.py

# 4. Frontend install, typecheck and production bundle
cd frontend
$env:NEXT_TELEMETRY_DISABLED = "1"
npm install --no-audit --no-fund --legacy-peer-deps
npx tsc --noEmit
npm run build
```

All benchmark randomness uses deterministic seeds (`seed=42`, Hypothesis `derandomize=True`), and commit/code digests bind generated manifests in `assurance/latest_manifest.json`.
