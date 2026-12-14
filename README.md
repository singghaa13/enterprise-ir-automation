# EIRA (Enterprise Incident Response Automation) Platform

EIRA is a modern, production-ready SaaS cybersecurity platform that delivers SOC-realistic Incident Response automation. It enables organizations to discover, scan, and act on telemetry across Windows endpoints dynamically from a centralized Dashboard UI.

## Architecture Highlights
EIRA utilizes a modern 3-tier architecture:

1. **Backend (Control Plane) - FastAPI & Python**
   - Handles JWT authentication and API endpoints. 
   - Manages and securely invokes the PowerShell automation workflow using `subprocess`.
2. **Execution Layer - PowerShell 7**
   - Retains the native rule-based detection engine mapped to MITRE ATT&CK.
   - Outputs robust telemetry including event logs, process tree heuristics, and potential C2 activity over WinRM.
3. **Frontend (Dashboard UI) - Next.js & React (Tailwind CSS)**
   - Exposes SOC tools via beautiful UI interfaces: Endpoints Management, Scan Triggering, and MITRE finding visualization.

## Signing in

The API and dashboard need a signed-in user. The first time you open the dashboard it asks you to create the first account; after that, only a signed-in user can add more accounts.

Set `SECRET_KEY` before `docker-compose up` (for example `export SECRET_KEY=$(openssl rand -hex 32)`). Without it the backend picks a random key on each start, so everyone has to sign in again after a restart. If the dashboard isn't served from `http://localhost:3000`, set `CORS_ORIGINS` to its address.

## Backend tests

```bash
cd backend
pip install -r requirements.txt pytest httpx
python -m pytest tests
```

## Rapid Deployment (Docker)

To run the whole system easily:
```bash
docker-compose up --build -d
```
- Access the **SOC Dashboard**: `http://localhost:3000`
- Access the **Backend API Models**: `http://localhost:8000/docs`

> **Note**: This MVP uses PostgreSQL for standard database handling, and creates a local DB under Docker volumes tracking all operations, scans, endpoints, and parsed findings. The `backend` Docker container is bundled with `powershell` (pwsh) to correctly handle and execute local/remote WinRM execution.
