#!/usr/bin/env bash
# ==============================================================================
# SentinelAI - Frontend Startup Script
# ==============================================================================
set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FRONTEND_DIR="$PROJECT_ROOT/frontend"

cd "$FRONTEND_DIR"

echo "=== Starting SentinelAI SOC Frontend ==="

# Check Node & npm
if ! command -v npm &> /dev/null; then
    echo "[x] Error: npm is not installed or not in PATH."
    exit 1
fi

# Install dependencies if node_modules missing
if [ ! -d "node_modules" ]; then
    echo "[*] Installing frontend dependencies (node_modules not found)..."
    npm install
fi

echo "[*] Launching Vite dev server on http://localhost:5173..."
exec npm run dev
