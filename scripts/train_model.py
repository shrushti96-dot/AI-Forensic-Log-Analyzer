"""Train and persist the IsolationForest anomaly detection model."""

import json
import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from src.anomaly_detector import train_isolation_forest
from src.log_ingestion import load_forensic_jsonl


def main():
    data_path = os.path.join(ROOT_DIR, "data", "forensic_logs.json")
    model_path = os.path.join(ROOT_DIR, "models", "forensic_ai_model.joblib")
    meta_path = os.path.join(ROOT_DIR, "models", "model_metadata.json")

    df = load_forensic_jsonl(data_path)
    if df.empty:
        raise RuntimeError(f"No valid logs found in {data_path}. Run scripts/generate_sample_logs.py first.")

    metadata = train_isolation_forest(df, model_path=model_path, metadata_path=meta_path)
    print("Model training complete:")
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
