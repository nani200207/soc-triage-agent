# ingestion.py
"""Ingestion module for SOC Triage Agent.

- Loads CICIDS 2017 CSV files.
- Extracts relevant fields.
- Generates textual alert description.
- Embeds using sentence-transformers all-MiniLM-L6-v2.
- Stores embeddings and metadata in ChromaDB.
"""

import os
import pandas as pd
from pathlib import Path
from typing import List, Dict

from sentence_transformers import SentenceTransformer
import chromadb
from chromadb.config import Settings
from dotenv import load_dotenv

# Load environment variables (if any)
load_dotenv()

# Initialize embedding model (local, no API calls)
EMBED_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
embedder = SentenceTransformer(EMBED_MODEL_NAME)

# Initialize ChromaDB client (persisted in local folder)
CHROMA_DB_PATH = Path(__file__).parent / "chroma_db"
client = chromadb.PersistentClient(path=str(CHROMA_DB_PATH))
collection_name = "cicids_alerts"
collection = client.get_or_create_collection(name=collection_name)

# Severity mapping as per specification
SEVERITY_MAP = {
    "DDoS": "CRITICAL",
    "Brute Force": "HIGH",
    "PortScan": "MEDIUM",
    "Bot": "HIGH",
    "BENIGN": "FALSE_POSITIVE",
}


def load_csv_files(csv_dir: str) -> List[pd.DataFrame]:
    """Load and sample all CSV files from a directory to avoid overloading local resources.

    Args:
        csv_dir: Directory containing CICIDS CSV files.
    Returns:
        List of pandas DataFrames.
    """
    dfs = []
    for file in Path(csv_dir).glob("*.csv"):
        print(f"Loading {file.name}...")
        # To avoid Out Of Memory or slow embedding, we read chunks or sample
        # We try to get a mix of BENIGN and attack labels
        try:
            # First read just the header to see columns
            df_sample = pd.read_csv(file, nrows=10)
            label_col = "Label" if "Label" in df_sample.columns else "label"
            
            # Read full or first 50000 rows to find attacks, then sample
            df_chunk = pd.read_csv(file, nrows=20000)
            if label_col in df_chunk.columns:
                # Group by label and take a sample of up to 100 from each group
                df_sampled = df_chunk.groupby(label_col, group_keys=False).apply(
                    lambda x: x.sample(min(len(x), 100), random_state=42)
                )
            else:
                df_sampled = df_chunk.sample(min(len(df_chunk), 200), random_state=42)
            
            print(f"Sampled {len(df_sampled)} rows from {file.name}")
            dfs.append(df_sampled)
        except Exception as e:
            print(f"Error reading {file.name}: {e}")
    return dfs


def extract_alert_fields(df: pd.DataFrame) -> List[Dict]:
    """Extract required fields and build a description per row.

    Returns a list of dictionaries with raw fields and generated description.
    """
    alerts = []
    for _, row in df.iterrows():
        src_ip = row.get("Source IP") or row.get("src_ip")
        dst_ip = row.get("Destination IP") or row.get("dst_ip")
        protocol = row.get("Protocol")
        duration_ms = row.get("Flow Duration")
        # Calculate bytes/sec and packets/sec if available
        bytes_per_sec = None
        if "Total Fwd Packets" in row and "Total Backward Packets" in row:
            # Approximation: total bytes not directly provided; use packet count as placeholder
            packets_per_sec = row.get("Total Fwd Packets") + row.get("Total Backward Packets")
        else:
            packets_per_sec = None
        # Use provided columns if they exist
        if "Flow Bytes/s" in row:
            bytes_per_sec = row["Flow Bytes/s"]
        if "Flow Packets/s" in row:
            packets_per_sec = row["Flow Packets/s"]
        label = row.get("Label")

        description = (
            f"Alert: {protocol} traffic from {src_ip} to {dst_ip}, "
            f"duration {duration_ms}ms, "
            f"{bytes_per_sec if bytes_per_sec is not None else 'N/A'} bytes/sec. "
            f"Type: {label}"
        )
        alerts.append({
            "src_ip": src_ip,
            "dest_ip": dst_ip,
            "protocol": protocol,
            "duration": duration_ms,
            "bytes_per_sec": bytes_per_sec,
            "packets_per_sec": packets_per_sec,
            "label": label,
            "description": description,
        })
    return alerts


def embed_and_store(alerts: List[Dict]):
    """Create embeddings for each alert description and store them in ChromaDB.
    """
    descriptions = [a["description"] for a in alerts]
    embeddings = embedder.encode(descriptions, show_progress_bar=True).tolist()

    # Prepare metadata list
    metadatas = []
    for a in alerts:
        severity = SEVERITY_MAP.get(a["label"], "UNKNOWN")
        
        def clean_val(v):
            if v is None or pd.isna(v):
                return "N/A"
            return str(v)
            
        metadatas.append({
            "src_ip": clean_val(a["src_ip"]),
            "dest_ip": clean_val(a["dest_ip"]),
            "protocol": clean_val(a["protocol"]),
            "label": clean_val(a["label"]),
            "severity": severity,
        })

    ids = [f"alert_{i}" for i in range(len(alerts))]
    collection.add(
        documents=descriptions,
        embeddings=embeddings,
        metadatas=metadatas,
        ids=ids,
    )
    print(f"Stored {len(alerts)} alerts in Chroma collection '{collection_name}'.")


def run_ingestion(csv_directory: str):
    """High‑level function to ingest all CSV files in a directory.
    """
    dataframes = load_csv_files(csv_directory)
    all_alerts = []
    for df in dataframes:
        all_alerts.extend(extract_alert_fields(df))
    embed_and_store(all_alerts)


if __name__ == "__main__":
    # Expect an environment variable or CLI argument for the CSV folder
    import argparse
    parser = argparse.ArgumentParser(description="Ingest CICIDS CSV files into ChromaDB.")
    parser.add_argument("--csv_dir", type=str, required=True, help="Path to folder containing CICIDS CSV files.")
    args = parser.parse_args()
    run_ingestion(args.csv_dir)
