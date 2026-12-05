"""Behavioral anomaly detection (IsolationForest), threat classification,
composite risk scoring, and human-readable explanation engine.
"""

import ipaddress
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

HIGH_RISK_USERS = {"root", "admin", "administrator", "guest", "system_override"}

FEATURE_COLUMNS = [
    "event_rarity",
    "source_rarity",
    "channel_code",
    "event_id_norm",
    "is_external_ip",
    "is_high_risk_user",
    "is_off_hours",
    "ip_event_burst",
]

CHANNEL_ENCODING = {
    "Application": 1.0,
    "System": 2.0,
    "Setup": 3.0,
    "Security": 4.0,
}


def _is_external_ip(ip_val: str) -> float:
    ip_str = str(ip_val).strip()
    if not ip_str or ip_str in ("Local_Machine", "localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return 0.0
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return 0.0 if (ip_obj.is_private or ip_obj.is_loopback) else 1.0
    except ValueError:
        return 0.0


def _is_off_hours(ts_val: str) -> float:
    try:
        dt = pd.to_datetime(ts_val, errors="coerce")
        if pd.isna(dt):
            return 0.0
        hour = int(dt.hour)
        return 1.0 if (hour >= 22 or hour < 6) else 0.0
    except Exception:
        return 0.0


def extract_features(df: pd.DataFrame, reference_stats: Dict[str, Any] = None) -> Tuple[np.ndarray, Dict[str, Any]]:
    """
    Converts normalized log DataFrame into a deterministic numeric feature matrix.
    When reference_stats is provided (inference time), uses stored training
    distributions for consistent scaling rather than ad-hoc category codes.
    """
    if df.empty:
        return np.empty((0, len(FEATURE_COLUMNS))), reference_stats or {}

    work = df.copy()
    if reference_stats is None:
        total = max(len(work), 1)
        event_freq = (work["event"].value_counts() / total).to_dict()
        source_freq = (work["source"].value_counts() / total).to_dict()
        reference_stats = {
            "event_freq": {str(k): float(v) for k, v in event_freq.items()},
            "source_freq": {str(k): float(v) for k, v in source_freq.items()},
        }
    else:
        event_freq = reference_stats.get("event_freq", {})
        source_freq = reference_stats.get("source_freq", {})

    work["event_rarity"] = work["event"].map(lambda x: 1.0 - float(event_freq.get(str(x), 0.0)))
    work["source_rarity"] = work["source"].map(lambda x: 1.0 - float(source_freq.get(str(x), 0.0)))
    work["channel_code"] = work["channel"].map(lambda c: CHANNEL_ENCODING.get(str(c), 0.5))
    work["event_id_norm"] = pd.to_numeric(work["event_id"], errors="coerce").fillna(0.0).clip(0, 10000) / 10000.0
    work["is_external_ip"] = work["ip"].map(_is_external_ip)
    work["is_high_risk_user"] = work["user"].map(lambda u: 1.0 if str(u).strip().lower() in HIGH_RISK_USERS else 0.0)
    work["is_off_hours"] = work["timestamp"].map(_is_off_hours)

    burst_counts = work.groupby(["ip", "event"])["event"].transform("count")
    work["ip_event_burst"] = np.log1p(burst_counts.astype(float))

    matrix = work[FEATURE_COLUMNS].astype(float).to_numpy()
    return matrix, reference_stats


def train_isolation_forest(
    df: pd.DataFrame,
    model_path: str,
    metadata_path: str = None,
    contamination: float = 0.08,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Trains and persists an IsolationForest artifact alongside feature statistics."""
    if df.empty:
        raise ValueError("Cannot train IsolationForest on an empty log dataset.")

    X, stats = extract_features(df, reference_stats=None)
    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=random_state,
        n_jobs=1,
    )
    model.fit(X)
    raw_preds = model.predict(X)
    anomaly_count = int((raw_preds == -1).sum())

    artifact = {
        "model": model,
        "feature_columns": FEATURE_COLUMNS,
        "reference_stats": stats,
        "contamination": contamination,
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "training_samples": int(len(df)),
    }
    os.makedirs(os.path.dirname(os.path.abspath(model_path)), exist_ok=True)
    joblib.dump(artifact, model_path)

    metadata = {
        "algorithm": "IsolationForest (unsupervised)",
        "feature_columns": FEATURE_COLUMNS,
        "contamination": contamination,
        "training_samples": int(len(df)),
        "anomalies_flagged_in_fit": anomaly_count,
        "trained_at": artifact["trained_at"],
    }
    if metadata_path:
        os.makedirs(os.path.dirname(os.path.abspath(metadata_path)), exist_ok=True)
        with open(metadata_path, "w", encoding="utf-8") as fh:
            json.dump(metadata, fh, indent=2)

    return metadata


def _classify_and_explain(row: pd.Series) -> Tuple[str, int, str, str]:
    """
    Combines cryptographic integrity, rule-based security heuristics, and
    IsolationForest outlier scores into threat category, risk score (0-100),
    severity level, and explainable reasoning.
    """
    reasons: List[str] = []
    score = 5

    integrity_ok = bool(row.get("integrity_valid", True))
    event_str = str(row.get("event", ""))
    event_lower = event_str.lower()
    event_id = int(row.get("event_id", 0) or 0)
    channel = str(row.get("channel", ""))
    user = str(row.get("user", ""))
    ip_val = str(row.get("ip", ""))
    is_ml_anomaly = bool(row.get("is_ml_anomaly", False))
    ml_score = float(row.get("ml_anomaly_score", 0.0))

    category = "Normal Activity"

    if not integrity_ok:
        category = "Integrity Tampering"
        score = max(score, 95)
        reasons.append("SHA-256 hash verification failed (possible log tampering)")

    if event_id == 4625 or "failed" in event_lower or "unauthorized" in event_lower:
        if category == "Normal Activity":
            category = "Credential Brute Force"
        score += 48
        reasons.append(f"Authentication failure pattern detected ({event_str}, Event ID {event_id})")

    if event_id == 4672 or "privilege" in event_lower or "admin" in event_lower:
        if category == "Normal Activity":
            category = "Privilege Escalation"
        score += 30
        reasons.append(f"Elevated privilege assignment ({event_str}, user '{user}')")

    if event_id == 6416 or "hardware" in event_lower or "bitlocker" in event_lower:
        if category == "Normal Activity":
            category = "Hardware / Peripheral Event"
        score += 22
        reasons.append(f"Hardware/storage security event ({event_str})")

    if _is_external_ip(ip_val) > 0:
        score += 22
        reasons.append(f"External/public source IP ({ip_val})")

    if user.strip().lower() in HIGH_RISK_USERS:
        score += 12
        reasons.append(f"Targeted privileged/default account ('{user}')")

    if _is_off_hours(str(row.get("timestamp", ""))) > 0 and (channel == "Security" or score > 20):
        score += 10
        reasons.append("Off-hours activity (22:00-06:00)")

    if is_ml_anomaly:
        if category == "Normal Activity":
            category = "Behavioral Outlier"
        score += 24
        reasons.append(f"IsolationForest behavioral anomaly (decision score: {ml_score:.3f})")

    score = int(max(0, min(100, score)))
    if score >= 80:
        severity = "Critical"
    elif score >= 55:
        severity = "High"
    elif score >= 30:
        severity = "Medium"
    else:
        severity = "Low"

    if not reasons:
        reasons.append("Baseline telemetry within expected behavioral profile")

    return category, score, severity, "; ".join(reasons)


def analyze_logs(df: pd.DataFrame, model_path: str) -> pd.DataFrame:
    """
    Runs persisted IsolationForest inference (training on-the-fly if artifact is missing)
    and attaches threat classification, risk score, severity, and explanations.
    """
    if df.empty:
        return df

    work = df.copy()

    if os.path.exists(model_path):
        artifact = joblib.load(model_path)
        model = artifact["model"]
        ref_stats = artifact.get("reference_stats")
    else:
        X_fit, ref_stats = extract_features(work, reference_stats=None)
        model = IsolationForest(n_estimators=150, contamination=0.08, random_state=42, n_jobs=1)
        model.fit(X_fit)

    X, _ = extract_features(work, reference_stats=ref_stats)
    preds = model.predict(X)
    decision_scores = model.decision_function(X)

    work["is_ml_anomaly"] = preds == -1
    work["ml_anomaly_score"] = np.round(decision_scores, 4)

    classified = work.apply(_classify_and_explain, axis=1, result_type="expand")
    work["threat_category"] = classified[0]
    work["risk_score"] = classified[1]
    work["severity"] = classified[2]
    work["explanation"] = classified[3]

    return work
