# AegisMesh V7 — Reproduction Instructions

All V7 benchmarks, formal checks, and test suites execute locally on CPU with zero paid APIs or Docker containers.

## 1. Run V7 Empirical Research Evaluation (JSON, CSV, LaTeX)
```powershell
cd C:\Users\SHAMAN\Desktop\AegisMesh\aegismesh
.\backend\.venv\Scripts\python.exe research\v7_eval.py --scaling-leaves 250
```
Outputs generated in `research/reports/`:
- `v7_evaluation_results.json`
- `v7_evaluation_summary.csv`
- `v7_evaluation_table.tex`

## 2. Run Bounded Formal Model Checkers (V6 + V7)
```powershell
cd C:\Users\SHAMAN\Desktop\AegisMesh\aegismesh
.\backend\.venv\Scripts\python.exe formal\v7\v7_model_checker.py
```

## 3. Run Real MCP Stdio Server Locally
```powershell
cd C:\Users\SHAMAN\Desktop\AegisMesh\aegismesh
.\backend\.venv\Scripts\python.exe -m integrations.mcp.stdio_server --org-id <ORG_ID>
```

## 4. Verify Database Migrations (Isolated Temp DB Only)
```powershell
cd C:\Users\SHAMAN\Desktop\AegisMesh\aegismesh\backend
$env:DATABASE_URL="sqlite:///./tmp_migration_check.db"
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic downgrade base
.\.venv\Scripts\python.exe -m alembic upgrade head
Remove-Item .\tmp_migration_check.db -Force
```

## 5. Run Full Backend Pytest & Frontend Production Build
```powershell
cd C:\Users\SHAMAN\Desktop\AegisMesh\aegismesh\backend
.\.venv\Scripts\python.exe -m pytest -v

cd ..\frontend
npx tsc --noEmit
npm run build
```
