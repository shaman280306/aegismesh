# Reproducing V6 Formal, Mutation & Assurance Results

```powershell
cd <REPO_ROOT>

# 1. Run all unit, integration, regression & Hypothesis property tests
cd backend
.\.venv\Scripts\pytest.exe -v

# 2. Run bounded formal verification across all V6 & V7 specifications
cd ..
.\backend\.venv\Scripts\python.exe formal\model_checker.py
.\backend\.venv\Scripts\python.exe formal\v7\v7_model_checker.py

# 3. Run full 5-trial empirical assurance + mutation research benchmark
.\backend\.venv\Scripts\python.exe research\v6_assurance_eval.py

# 4. Generate signed Assurance Manifest (including 8-mutant AST kill check)
$env:PYTHONPATH="backend;."
.\backend\.venv\Scripts\python.exe -c "from pathlib import Path; from app.assurance.manifest import AssuranceOrchestrator; print(AssuranceOrchestrator(Path('.')).run_assurance(include_mutation=True)['manifest']['overall_status'])"
```
