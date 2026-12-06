# SentinelAI — Installation & Setup Guide

This guide enables a fresh developer or evaluator to clone, configure, run, and evaluate SentinelAI on a local machine from scratch without guesswork.

---

## 1. System Requirements

- **Operating System**: macOS (Apple Silicon / Intel), Linux (Ubuntu 22.04+), or Windows (WSL2 recommended).
- **Python**: Python 3.11, 3.12, or 3.13.
- **Node.js**: Node.js v18.0+ or v20.0+ with `npm`.
- **Database**: MongoDB Community Edition (v6.0 or v7.0).
- **Disk Space**: At least 2 GB free disk space for dependencies and models.

---

## 2. Step 1: Start MongoDB

Ensure the local MongoDB daemon is active on default port `27017`:

```bash
# macOS (Homebrew)
brew services start mongodb-community

# Linux (systemd)
sudo systemctl start mongod

# Verify MongoDB is responding
mongosh --eval "db.adminCommand('ping')"
```

*(Expected output: `{ ok: 1 }`)*

---

## 3. Step 2: Python Environment Setup

Navigate to the project root directory and configure a virtual environment:

```bash
# Create virtual environment
python3 -m venv .venv

# Activate virtual environment
# macOS / Linux:
source .venv/bin/activate
# Windows (PowerShell):
# .venv\Scripts\Activate.ps1

# Upgrade pip and install backend dependencies
pip install --upgrade pip
pip install fastapi uvicorn pydantic scikit-learn joblib motor pymongo python-jose passlib bcrypt python-multipart httpx google-genai
```

---

## 4. Step 3: Frontend Dependencies Setup

Install the required Node packages for the React frontend:

```bash
cd frontend
npm install
cd ..
```

---

## 5. Step 4: Environment Configuration

Copy the template configuration file to `.env`:

```bash
cp .env.example .env
```

Review `.env`:
```ini
HOST=0.0.0.0
PORT=8000
DEBUG=false
CORS_ORIGINS=http://localhost:5173,http://localhost:3000
MONGODB_URI=mongodb://localhost:27017
MONGODB_DATABASE=insider_threat

# Optional: Set your Google AI Studio key for live Gemini 2.5 Flash reasoning.
# If omitted, SentinelAI automatically uses deterministic fallback rule reasoning.
GEMINI_API_KEY=

JWT_SECRET=replace_with_a_secure_random_32_byte_secret_key
JWT_ALGORITHM=HS256
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=60

# Optional: Email OTP Verification (set EMAIL_VERIFICATION_ENABLED=true in production)
EMAIL_VERIFICATION_ENABLED=false
EMAIL_PROVIDER=gmail

# Gmail SMTP TLS (requires Google 2FA + 16-character App Password, never account password)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM_EMAIL=

# Alternative: Resend REST API
RESEND_API_KEY=
RESEND_FROM_EMAIL=SentinelAI Security <onboarding@resend.dev>
OTP_HASH_SECRET=replace_with_a_separate_secure_random_32_byte_otp_secret
```

### Cloud Deployment Notes (Render + Vercel + Atlas)

- **Backend (Render)**: Set `ENVIRONMENT=production`, `CORS_ORIGINS=https://<your-vercel-domain>`, strong 64-hex `JWT_SECRET` and distinct `OTP_HASH_SECRET`, and configure either Gmail SMTP (`EMAIL_PROVIDER=gmail`, `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_USERNAME`, `SMTP_PASSWORD` App Password, `SMTP_FROM_EMAIL`) or Resend (`EMAIL_PROVIDER=resend`, verified domain `RESEND_FROM_EMAIL`, `RESEND_API_KEY`).
- **Frontend (Vercel)**: Set `VITE_API_BASE_URL=https://<your-render-service>.onrender.com` and `VITE_WS_URL=wss://<your-render-service>.onrender.com`.

---

## 6. Step 5: Start the Platform

### Option A: Using Convenience Scripts (Recommended)

```bash
# Terminal 1: Start FastAPI Backend
./scripts/start_backend.sh

# Terminal 2: Start React Frontend
./scripts/start_frontend.sh
```

### Option B: Manual Commands

```bash
# Terminal 1: Backend
source .venv/bin/activate
export PYTHONPATH="backend:$PYTHONPATH"
uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000 --reload

# Terminal 2: Frontend
cd frontend
npm run dev
```

---

## 7. Step 6: Verify Service Endpoints

- **SOC Web Dashboard**: `http://localhost:5173`
- **FastAPI OpenAPI Documentation**: `http://localhost:8000/docs`
- **Backend Health Check**: `http://localhost:8000/health`

---

## 8. Step 7: Automated Test Suite

Run the full automated regression suite to ensure all backend services, machine learning models, and security hardening tests pass:

```bash
source .venv/bin/activate
pytest tests/ -v
```

*(Expected output: `247 passed in ~25s`)*

Run the frontend production build verification:

```bash
npm --prefix frontend run build
```

*(Expected output: `✓ built in ~300ms`)*

---

## 9. Default Login Credentials

Upon fresh database start, register an administrator or analyst user via `http://localhost:5173/register`:

- **Name**: SOC Lead
- **Email**: `analyst@sentinel.ai`
- **Password**: `Password123!`

The system automatically grants analyst permissions for incident triage, case management, and AI investigations.
