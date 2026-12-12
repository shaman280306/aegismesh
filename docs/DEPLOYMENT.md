# Deployment Guide

## Local Development (CPU / SQLite)
- Backend: SQLite (`aegismesh_dev.db`), Uvicorn `--workers 1`, zero Docker containers required.
- Frontend: Next.js App Router with `NEXT_TELEMETRY_DISABLED=1`.

## Optional Production / PostgreSQL Mode
Set `DATABASE_URL=postgresql+psycopg://aegismesh:aegismesh@postgres:5432/aegismesh` in `.env` and run `alembic upgrade head`. Dockerfiles and `docker-compose.yml` are provided under `infrastructure/docker/` and repository root.
