# Backend Service - FastAPI

The backend service coordinates threat telemetry ingestion, runs anomaly detection inference using Isolation Forest, interfaces with MongoDB for persistence, and interacts with the Google Gemini API to generate natural language threat explanations.

## Directory Structure

```
backend/
├── app/
│   ├── api/          # FastAPI routers and route handlers
│   ├── core/         # Settings, environment configuration, constants
│   ├── db/           # MongoDB client and persistence layer
│   ├── models/       # Pydantic data validation schemas
│   ├── services/     # Isolation Forest ML inference & Gemini AI services
│   ├── __init__.py
│   └── main.py       # FastAPI application entrypoint
├── requirements.txt  # Python package dependencies
└── README.md
```

## Running the Backend

### 1. Create and Activate Virtual Environment
From project root:
```bash
python3 -m venv venv
source venv/bin/activate  # macOS / Linux
# or: venv\Scripts\activate on Windows
```

### 2. Install Dependencies
```bash
pip install -r backend/requirements.txt
```

### 3. Start the Server
```bash
cd backend
python -m uvicorn app.main:app --reload --port 8000
```

- API Docs (Swagger UI): http://localhost:8000/docs
- Health Check: http://localhost:8000/api/v1/health
