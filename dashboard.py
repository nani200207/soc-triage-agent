# dashboard.py
"""Streamlit dashboard for SOC Triage Agent.

Features:
- Dark theme with SOC aesthetic.
- Sidebar metrics for severity counts.
- Three tabs: Live Triage, Incident Report, Threat Map.
- Uses the LangGraph agent defined in agent.py.
"""

import streamlit as st
import pandas as pd
import json
import os
import requests
from pathlib import Path
import base64

# Set page config with dark theme
st.set_page_config(page_title="SOC Alert Triage Dashboard", layout="wide")

# Apply custom CSS for dark background and accent colors
st.markdown(
    """
    <style>
    .stApp {background-color: #0e1117; color: #e0e0e0;}
    .metric-card {background: rgba(255,255,255,0.05); padding: 1rem; border-radius: 0.5rem;}
    .severity-critical {color: #ff4d4d;}
    .severity-high {color: #ffad33;}
    .severity-medium {color: #ffd966;}
    .severity-fp {color: #9bbb59;}
    </style>
    """,
    unsafe_allow_html=True,
)

# Helper to load the agent endpoint (FastAPI server)
AGENT_URL = os.getenv("AGENT_API_URL", "http://localhost:8000/api/triage")

# Sidebar metrics placeholders – will be updated after triage runs
if "metrics" not in st.session_state:
    st.session_state.metrics = {
        "total": 0,
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "FALSE_POSITIVE": 0,
        "last_scan": "-",
    }

with st.sidebar:
    st.header("📊 Summary")
    st.markdown(f"**Total Alerts**  \n<div class='metric-card'>{st.session_state.metrics['total']}</div>", unsafe_allow_html=True)
    st.markdown(f"**CRITICAL**  \n<div class='metric-card severity-critical'>{st.session_state.metrics['CRITICAL']}</div>", unsafe_allow_html=True)
    st.markdown(f"**HIGH**  \n<div class='metric-card severity-high'>{st.session_state.metrics['HIGH']}</div>", unsafe_allow_html=True)
    st.markdown(f"**MEDIUM**  \n<div class='metric-card severity-medium'>{st.session_state.metrics['MEDIUM']}</div>", unsafe_allow_html=True)
    st.markdown(f"**FALSE POSITIVE**  \n<div class='metric-card severity-fp'>{st.session_state.metrics['FALSE_POSITIVE']}</div>", unsafe_allow_html=True)
    st.markdown(f"**Last Scan**  \n<div class='metric-card'>{st.session_state.metrics['last_scan']}</div>", unsafe_allow_html=True)

# Main tabs
tab1, tab2, tab3 = st.tabs(["Live Triage", "Incident Report", "Threat Map"])

# ------------------- TAB 1: Live Triage -------------------
with tab1:
    st.subheader("📥 Upload CICIDS CSV or Paste Raw Alert Text")
    uploaded_file = st.file_uploader("Choose a CSV file", type=["csv"])
    raw_text = st.text_area("Or paste raw alert text (one per line)")
    run_btn = st.button("🚀 Run Triage")

    if run_btn:
        if not uploaded_file and not raw_text.strip():
            st.warning("Please provide a CSV file or raw alert text.")
        else:
            with st.spinner("Running triage..."):
                # Prepare payload for FastAPI
                if uploaded_file:
                    df = pd.read_csv(uploaded_file)
                    alerts = df.to_dict(orient="records")
                else:
                    # Very naive split – each line considered a raw alert string
                    alerts = [{"raw_text": line.strip()} for line in raw_text.splitlines() if line.strip()]
                payload = {"alerts": alerts}
                try:
                    response = requests.post(AGENT_URL, json=payload, timeout=120)
                    response.raise_for_status()
                    data = response.json()
                except Exception as e:
                    st.error(f"Error contacting triage service: {e}")
                else:
                    # Update sidebar metrics based on classifications
                    classifications = data.get("classifications", [])
                    # Reset counts
                    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "FALSE_POSITIVE": 0}
                    for c in classifications:
                        cat = c.get("classification")
                        if cat in counts:
                            counts[cat] += 1
                    st.session_state.metrics.update({
                        "total": len(classifications),
                        "CRITICAL": counts["CRITICAL"],
                        "HIGH": counts["HIGH"],
                        "MEDIUM": counts["MEDIUM"],
                        "FALSE_POSITIVE": counts["FALSE_POSITIVE"],
                        "last_scan": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S"),
                    })
                    # Save results to session state immediately to prevent NameError
                    st.session_state.last_result = data
                    st.session_state.last_report = data.get("report", "")
                    st.rerun()

    # After run, display alert cards if classifications exist in session state
    if "last_result" in st.session_state:
        result = st.session_state.last_result
        for alert in result.get("classifications", []):
            severity = alert.get("classification", "UNKNOWN")
            color_class = {
                "CRITICAL": "severity-critical",
                "HIGH": "severity-high",
                "MEDIUM": "severity-medium",
                "FALSE_POSITIVE": "severity-fp",
            }.get(severity, "")
            # Correlate classification with corresponding enriched alert using index
            alert_id = alert.get("alert_id", "")
            try:
                alert_idx = int(alert_id.split("_")[-1])
                enriched = result.get("enriched_alerts", [])[alert_idx]
                src_ip = enriched.get("src_ip", "N/A") or "N/A"
                dest_ip = enriched.get("dest_ip", "N/A") or "N/A"
            except Exception:
                src_ip = "N/A"
                dest_ip = "N/A"
                
            with st.container():
                st.markdown(f"<div class='metric-card {color_class}'>**{severity}** • {alert.get('alert_id')} </div>", unsafe_allow_html=True)
                st.write(f"**Source → Destination:** `{src_ip}` → `{dest_ip}`")
                st.write(f"**Confidence:** {alert.get('confidence', 0):.2f}")
                # Expandable reasoning
                reasoning = alert.get("reasoning", "")
                with st.expander("Reasoning"):
                    st.write(reasoning)

# ------------------- TAB 2: Incident Report -------------------
with tab2:
    st.subheader("📝 Incident Report")
    if "last_report" in st.session_state:
        st.markdown(st.session_state.last_report, unsafe_allow_html=False)
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Download as PDF"):
                # Simple conversion using base64 – placeholder
                pdf_bytes = st.session_state.last_report.encode("utf-8")
                b64 = base64.b64encode(pdf_bytes).decode()
                href = f"data:application/pdf;base64,{b64}"
                st.markdown(f"[Download PDF]({href})")
        with col2:
            if st.button("Download as DOCX"):
                # Placeholder – in real code use python-docx to generate
                docx_bytes = st.session_state.last_report.encode("utf-8")
                b64 = base64.b64encode(docx_bytes).decode()
                href = f"data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64,{b64}"
                st.markdown(f"[Download DOCX]({href})")
    else:
        st.info("Run a triage first to generate a report.")

# ------------------- TAB 3: Threat Map -------------------
with tab3:
    st.subheader("🌐 Threat Map")
    if "last_result" in st.session_state:
        enriched = st.session_state.last_result.get("enriched_alerts", [])
        if enriched:
            rows = []
            for a in enriched:
                ip = a.get("src_ip")
                abuse = a.get("abuse_info", {})
                rows.append({
                    "IP": ip,
                    "AbuseScore": abuse.get("abuseConfidenceScore", "N/A"),
                    "Country": abuse.get("country", "N/A"),
                    "Protocol": a.get("protocol", "N/A"),
                    "Label": a.get("label", "N/A"),
                })
            df = pd.DataFrame(rows)
            st.dataframe(df)
        else:
            st.info("No enriched data available.")
    else:
        st.info("Run a triage first to view threat map.")

