# SOC Triage Agent

## Problem Statement
The **SOC Alert Triage Agent** automates the analysis of network alerts, classifies them by severity, enriches them with historical context and external threat intelligence, and generates concise incident reports. It combines Retrieval‑Augmented Generation (RAG) with Google Gemini, LangGraph orchestration, ChromaDB vector store, and AbuseIPDB sanity checks to provide a reliable, low‑hallucination workflow for security operations centers.

## Architecture Diagram (ASCII)
```
+----------------+       +----------------+       +----------------+
|   CICIDS CSV   | --->  |  ingestion.py  | --->  |  ChromaDB      |
+----------------+       +----------------+       +----------------+
                                                      |
                                                      v
+----------------+      +----------------+   +-------------------+
| FastAPI server | ---> |  agent.py     |---| LangGraph workflow |
| (server.py)    |      | (LangGraph)   |   +-------------------+
+----------------+      +----------------+            |
        ^                   |                         v
        |   +----------------+               +----------------+
        |   |  Streamlit UI  | <------------| dashboard.py   |
        |   | (dashboard.py) |               +----------------+
        |   +----------------+                     |
        |               ^                         |
        |               |                         |
        +---------------+-------------------------+
```

## Repository Structure
```
soc-triage-agent/
├── agent.py               # LangGraph orchestration, Gemini LLM
├── ingestion.py           # CSV ingestion, embedding, ChromaDB storage
├── dashboard.py           # Streamlit UI (dark SOC theme)
├── server.py              # FastAPI endpoints
├── report.py              # (optional) helper for report formatting
├── requirements.txt       # Python dependencies
├── .env                   # Environment variables template
├── n8n_workflow.json     # n8n automation for Slack alerts
└── README.md              # This document
```

## Quick Start
1. **Clone the repo** and navigate to the folder:
   ```bash
   git clone <repo-url>
   cd soc-triage-agent
   ```
2. **Create a virtual environment** and install dependencies:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate   # Windows
   pip install -r requirements.txt
   ```
3. **Create a `.env` file** from the template and fill in your keys:
   ```bash
   cp .env.template .env
   # edit .env, set GOOGLE_API_KEY and ABUSEIPDB_API_KEY
   ```
4. **Download the CICIDS 2017 dataset** (CSV format) from:
   https://www.unb.ca/cic/datasets/ids-2017.html
   - Extract the CSV files into a folder, e.g. `data/cicids/`.
5. **Run the ingestion script** to populate ChromaDB:
   ```bash
   python ingestion.py --csv_dir data/cicids
   ```
6. **Start the FastAPI server**:
   ```bash
   uvicorn server:app --reload
   ```
   The API will be available at `http://localhost:8000`.
7. **Launch the Streamlit dashboard** (it will call the API above):
   ```bash
   streamlit run dashboard.py
   ```
   - Use the *Live Triage* tab to upload a CSV or paste raw alert text.
   - After processing, the sidebar shows severity metrics and the *Incident Report* tab displays the generated Markdown report.
8. **Optional: n8n Automation**
   - Import `n8n_workflow.json` into n8n.
   - Adjust the `folderPath` parameter to point at the directory where new CSV alerts are dropped.
   - Ensure the FastAPI server is reachable from n8n.
   - The workflow will post CRITICAL alerts to Slack every hour.

## Example Output (Incident Report excerpt)
```
# Executive Summary
During the latest scan 12 alerts were observed. 2 were classified as CRITICAL, 3 as HIGH, 4 as MEDIUM, and 3 as FALSE_POSITIVE.

## Critical Findings
- **Alert 0** – DDoS traffic from 192.168.1.45 to 10.0.0.8 (TCP, 1200ms). AbuseIPDB confidence 92%. Immediate action: block source IP at perimeter firewall.
- **Alert 1** – Brute Force attempts on SSH from 203.0.113.12. Recommended: enforce rate‑limit and MFA.

## Recommendations
1. Block IP 192.168.1.45 on IDS/IPS.
2. Deploy MFA for SSH services.
3. Review firewall rules for outbound traffic.
```

## Notes & Future Work
- **Hallucination check** retries up to 3 times before falling back.
- **Scalability**: ChromaDB runs locally; for production migrate to a persistent vector DB.
- **Extensibility**: Additional enrichment sources (e.g., VirusTotal) can be added as new LangGraph nodes.

---
*Generated with the help of Google Gemini, LangGraph, and the Antigravity AI coding assistant.*
