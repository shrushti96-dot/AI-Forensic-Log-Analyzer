"""Forensic Markdown and JSON summary report generators."""

from datetime import datetime, timezone
from typing import Any, Dict

import pandas as pd


def build_summary_stats(df: pd.DataFrame) -> Dict[str, Any]:
    """Computes high-level SIEM KPI statistics from analyzed logs."""
    if df.empty:
        return {
            "total_events": 0,
            "critical_count": 0,
            "high_count": 0,
            "anomalies_count": 0,
            "tampered_count": 0,
            "unique_ips": 0,
            "avg_risk_score": 0.0,
        }

    return {
        "total_events": int(len(df)),
        "critical_count": int((df["severity"] == "Critical").sum()),
        "high_count": int((df["severity"] == "High").sum()),
        "anomalies_count": int(df["is_ml_anomaly"].sum()),
        "tampered_count": int((df["integrity_status"] == "TAMPERED").sum()),
        "unique_ips": int(df["ip"].nunique()),
        "avg_risk_score": round(float(df["risk_score"].mean()), 1),
    }


def generate_markdown_report(df: pd.DataFrame) -> str:
    """Generates a downloadable Markdown forensic incident report."""
    stats = build_summary_stats(df)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        "# AI Forensic Log Analyzer — Incident & Integrity Report",
        "",
        f"- **Generated:** {generated_at}",
        f"- **Total Events Analyzed:** {stats['total_events']}",
        f"- **Critical / High Threats:** {stats['critical_count']} Critical, {stats['high_count']} High",
        f"- **IsolationForest Anomalies Flagged:** {stats['anomalies_count']}",
        f"- **SHA-256 Integrity Failures (Tampered):** {stats['tampered_count']}",
        f"- **Unique Source IPs:** {stats['unique_ips']}",
        f"- **Mean Composite Risk Score:** {stats['avg_risk_score']} / 100",
        "",
        "## Top Flagged Security Events",
        "",
        "| Timestamp | Channel | Event | User | Source IP | Risk | Severity | Category | Integrity | Explanation |",
        "| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- |",
    ]

    if not df.empty:
        top_df = df.sort_values(by="risk_score", ascending=False).head(25)
        for _, row in top_df.iterrows():
            lines.append(
                f"| {row['timestamp']} | {row['channel']} | {row['event']} | {row['user']} | "
                f"{row['ip']} | {row['risk_score']} | {row['severity']} | {row['threat_category']} | "
                f"{row['integrity_status']} | {row['explanation']} |"
            )

    lines.extend(
        [
            "",
            "---",
            "*Note: Anomaly detection combines unsupervised IsolationForest outlier scoring with deterministic security heuristics and SHA-256 log verification.*",
        ]
    )
    return "\n".join(lines)
