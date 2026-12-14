# AegisMesh V7 — Reproduction Instructions

All V7 benchmarks, formal checks, and test suites execute locally on CPU with zero paid APIs or Docker containers.

## 1. Run V7 Empirical Research Evaluation (JSON, CSV, LaTeX)
```powershell
cd <REPO_ROOT>
.\backend\.venv\Scripts\python.exe research\v7_eval.py --scaling-leaves 250
```
Outputs generated in `research/reports/`:
- `v7_evaluation_results.json`
- `v7_evaluation_summary.csv`
- `v7_evaluation_table.tex`

## 2. Run Bounded Formal Model Checkers (V6 + V7) & TLA+ TLC
```powershell
cd <REPO_ROOT>
.\backend\.venv\Scripts\python.exe formal\model_checker.py
.\backend\.venv\Scripts\python.exe formal\v7\v7_model_checker.py
```
If Eclipse Temurin JDK 21+ and `tla2tools.jar` are available (`$env:LOCALAPPDATA\tlaplus\tla2tools.jar`), run TLC directly against `formal/v7/*.tla`.

## 3. Run Real MCP Stdio Server Locally
```powershell
cd <REPO_ROOT>
.\backend\.venv\Scripts\python.exe -m integrations.mcp.stdio_server --org-id <ORG_ID>
```

## 4. Verify Database Migrations (Isolated Temp DB Only)
```powershell
cd <REPO_ROOT>\backend
$env:DATABASE_URL="sqlite:///./tmp_migration_check.db"
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic downgrade base
.\.venv\Scripts\python.exe -m alembic upgrade head
Remove-Item .\tmp_migration_check.db -Force
```

## 5. Run Full Backend Pytest & Frontend Production Build
```powershell
cd <REPO_ROOT>\backend
.\.venv\Scripts\python.exe -m pytest -v

cd ..\frontend
npm install --no-audit --no-fund --legacy-peer-deps
npx tsc --noEmit
npm run build
```
