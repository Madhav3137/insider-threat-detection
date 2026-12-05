#!/usr/bin/env bash
# ==============================================================================
# SentinelAI - Backend Startup Script
# ==============================================================================
set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

echo "=== Starting SentinelAI Backend Service ==="

# Check virtual environment
if [ -d ".venv" ]; then
    echo "[*] Activating virtual environment (.venv)..."
    source .venv/bin/activate
elif [ -d "venv" ]; then
    echo "[*] Activating virtual environment (venv)..."
    source venv/bin/activate
else
    echo "[!] Warning: No .venv or venv directory detected. Using system Python."
fi

# Check .env file
if [ ! -f ".env" ]; then
    if [ -f ".env.example" ]; then
        echo "[*] No .env found. Creating .env from .env.example..."
        cp .env.example .env
    fi
fi

# Ensure Python path includes backend
export PYTHONPATH="$PROJECT_ROOT/backend:$PROJECT_ROOT:$PYTHONPATH"

# Check MongoDB connectivity (non-blocking warning)
echo "[*] Verifying MongoDB connectivity..."
python3 -c "
import sys
try:
    import pymongo
    client = pymongo.MongoClient('mongodb://localhost:27017', serverSelectionTimeoutMS=2000)
    client.admin.command('ping')
    print('    [✓] MongoDB connection successful.')
except Exception as e:
    print('    [!] Warning: MongoDB does not seem to be running on localhost:27017.')
    print('        Please ensure mongod is started: brew services start mongodb-community')
" || true

# Launch FastAPI server with Uvicorn (scoped strictly to backend/app so WatchFiles
# never watches frontend/, node_modules/, datasets/, .venv/, logs, or caches)
echo "[*] Launching FastAPI backend on http://localhost:8000 (API docs at http://localhost:8000/docs)..."
exec uvicorn app.main:app \
  --app-dir backend \
  --host 0.0.0.0 \
  --port 8000 \
  --reload \
  --reload-dir "$PROJECT_ROOT/backend/app" \
  --reload-exclude "*.pyc" \
  --reload-exclude "*.pyo" \
  --reload-exclude "__pycache__" \
  --reload-exclude "*.log"
