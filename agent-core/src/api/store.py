from typing import Dict, Any

# In-memory store for active runs (mirrored to PostgreSQL in production)
RUNS_STORE: Dict[str, Dict[str, Any]] = {}

