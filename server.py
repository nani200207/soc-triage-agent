# server.py
"""FastAPI server exposing the SOC Triage pipeline.

Endpoints:
- POST /api/triage: Accepts JSON with alerts or CSV upload, runs the LangGraph workflow, returns classifications and report.
- POST /api/webhook: Accepts a single alert (JSON), runs only parsing, enrichment, classification, and returns result instantly.
- GET /api/health: Simple health check returning total processed alerts.
"""

import os
import io
import uvicorn
import pandas as pd
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import List, Any, Dict

# Import the compiled LangGraph workflow from agent.py
from agent import app as triage_app, TriageState, parse_alerts, enrich_context, classify_alert

app = FastAPI(title="SOC Triage API", version="1.0.0")

# Simple in‑memory counter for health endpoint
processed_alerts = 0

class AlertPayload(BaseModel):
    alerts: List[Dict] = Field(..., description="List of alert objects (CSV rows as dicts or raw alert dicts)")

@app.post("/api/triage")
async def triage(payload: AlertPayload):
    global processed_alerts
    raw_alerts = payload.alerts
    if not raw_alerts:
        raise HTTPException(status_code=400, detail="No alerts provided.")
    # Run the full LangGraph workflow
    result: Dict = await triage_app.ainvoke({"raw_alerts": raw_alerts})
    processed_alerts += len(raw_alerts)
    return JSONResponse(content={
        "classifications": result.get("classifications", []),
        "enriched_alerts": result.get("enriched_alerts", []),
        "investigation": result.get("investigation", []),
        "report": result.get("report", ""),
    })

@app.post("/api/webhook")
async def webhook(alert: Dict):
    """Receive a single real‑time alert, classify and return reasoning quickly."""
    # Re‑use the node functions directly to avoid graph-slicing overhead
    temp_state = TriageState(raw_alerts=[alert])
    
    # Run parsing, enrichment, and classification synchronously
    parsed = parse_alerts(temp_state)
    temp_state.parsed_alerts = parsed["parsed_alerts"]
    
    enriched = enrich_context(temp_state)
    temp_state.enriched_alerts = enriched["enriched_alerts"]
    
    classified = classify_alert(temp_state)
    temp_state.classifications = classified["classifications"]
    
    return JSONResponse(content={"classification": temp_state.classifications[0]})

@app.get("/api/health")
async def health():
    return {"status": "ok", "total_alerts_processed": processed_alerts}

if __name__ == "__main__":
    # Run with uvicorn; host/port can be overridden via env vars
    uvicorn.run("server:app", host="0.0.0.0", port=8000, reload=True)
