# Deployment Guide (Local SQLite & Cloud Render + Neon + Vercel)

## 1. Local Development (CPU-First / SQLite Mode)
- Zero Docker containers or external databases required.
- Uses `sqlite:///./aegismesh_dev.db` and single-worker Uvicorn (`--workers 1`).

```powershell
# Backend
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --workers 1

# Frontend
cd frontend
$env:NEXT_TELEMETRY_DISABLED="1"
npm run dev
```

---

## 2. Cloud Deployment: Neon PostgreSQL + Render (Backend) + Vercel (Frontend)

### Step A: Provision Neon PostgreSQL
1. Create a free PostgreSQL database at [neon.tech](https://neon.tech).
2. Copy the connection string (either `postgres://...` or `postgresql://...` with `?sslmode=require`).
3. AegisMesh automatically normalizes `postgres://` and `postgresql://` to `postgresql+psycopg://` on boot and applies `alembic upgrade head` + demo workspace seeding automatically.

### Step B: Deploy Backend on Render (`render.yaml`)
1. Connect your GitHub repository (`shaman280306/aegismesh`) on Render using **Blueprint** (`render.yaml`) or a Python Web Service.
2. **Build Command:** `pip install --upgrade pip && pip install -r backend/requirements.txt`
3. **Start Command:** `cd backend && PYTHONPATH=.. uvicorn app.main:app --host 0.0.0.0 --port $PORT --workers 1`
4. **Health Check Path:** `/api/v1/health`
5. **Render Environment Variables (`APP_ENV=production` fails closed unless enforced):**
```env
APP_ENV=production
DEBUG=false
REQUIRE_AUTH=true
AUTO_SEED_DEMO=false
PYTHONPATH=.
DATABASE_URL=postgresql://USER:PASSWORD@EP-HOST.neon.tech/neondb?sslmode=require
AEGIS_SECRET_KEY=<generate-random-64-char-hex-secret>
FRONTEND_URL=https://your-aegismesh-app.vercel.app
CORS_ORIGINS=https://your-aegismesh-app.vercel.app
CORS_ORIGIN_REGEX=
# Optional free-tier LLM key for Live LLM Agent Mode:
GROQ_API_KEY=
```

> [!IMPORTANT]
> Production startup rejects `DEBUG=true`, `REQUIRE_AUTH=false`, `AUTO_SEED_DEMO=true`, short/default `AEGIS_SECRET_KEY`, and wildcard CORS patterns (`*` or `*.vercel.app`). In production (`REQUIRE_AUTH=true`), create your tenant account via `/login` -> Register (new organization) rather than passwordless demo bootstrap.

### Step C: Deploy Frontend on Vercel (`frontend/`)
1. Import the repository on Vercel and set **Root Directory** to `frontend`.
2. Vercel automatically detects `frontend/vercel.json` (`npm install --legacy-peer-deps` & `npm run build` — `--legacy-peer-deps` is required due to React 19 peer dependency constraints).
3. **Vercel Environment Variables:**
```env
NEXT_PUBLIC_API_BASE_URL=https://aegismesh-api.onrender.com/api/v1
NEXT_TELEMETRY_DISABLED=1
```
4. Copy the exact live Vercel URL into Render's `FRONTEND_URL` and `CORS_ORIGINS` variables (wildcard subdomain matching is intentionally disabled).
