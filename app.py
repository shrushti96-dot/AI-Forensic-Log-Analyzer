"""AI Forensic Log Analyzer — Interactive SIEM & Anomaly Investigation Dashboard."""

import os
import tempfile

import pandas as pd
import plotly.express as px
import streamlit as st

from src.anomaly_detector import analyze_logs
from src.generators import simulate_attack_burst
from src.log_ingestion import import_raw_log_file, load_forensic_jsonl
from src.report_generator import build_summary_stats, generate_markdown_report

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOGS_PATH = os.path.join(ROOT_DIR, "data", "forensic_logs.json")
DEFAULT_RAW_LOG_PATH = os.path.join(ROOT_DIR, "data", "Windows_2k.log")
MODEL_PATH = os.path.join(ROOT_DIR, "models", "forensic_ai_model.joblib")

st.set_page_config(
    page_title="AI Forensic Log Analyzer — SIEM & Anomaly Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    .stApp { background-color: #0b1120; color: #e2e8f0; }
    .siem-header {
        background: linear-gradient(135deg, #0f172a 0%, #16233b 100%);
        border: 1px solid #1e293b;
        border-radius: 8px;
        padding: 1rem 1.4rem;
        margin-bottom: 1rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    .siem-title {
        font-size: 1.55rem;
        font-weight: 700;
        color: #f8fafc;
        margin: 0;
    }
    .siem-sub {
        font-size: 0.82rem;
        color: #94a3b8;
        margin-top: 0.25rem;
    }
    .kpi-card {
        background: #111827;
        border: 1px solid #1f2937;
        border-radius: 6px;
        padding: 0.75rem 1rem;
    }
    .kpi-label {
        font-size: 0.72rem;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .kpi-val {
        font-size: 1.5rem;
        font-weight: 700;
        color: #f8fafc;
        margin-top: 0.15rem;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

st.markdown(
    """
    <div class="siem-header">
        <div>
            <h1 class="siem-title">AI Forensic Log Analyzer</h1>
            <div class="siem-sub">SHA-256 Cryptographic Log Verification · IsolationForest Anomaly Detection · Explainable Threat Triage</div>
        </div>
        <div style="text-align:right; font-size:0.78rem; color:#38bdf8;">
            Local Forensic Engine Active
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(show_spinner=False)
def load_and_score_jsonl(path: str, mtime: float) -> pd.DataFrame:
    _ = mtime
    df_raw = load_forensic_jsonl(path)
    if df_raw.empty:
        return df_raw
    return analyze_logs(df_raw, MODEL_PATH)


@st.cache_data(show_spinner=False)
def load_and_score_raw(path: str, limit: int = 500) -> pd.DataFrame:
    records = import_raw_log_file(path, limit=limit)
    if not records:
        return pd.DataFrame()
    df_raw = pd.DataFrame(records)
    df_raw["integrity_valid"] = True
    df_raw["integrity_status"] = "VERIFIED"
    df_raw["hash"] = "ephemeral"
    df_raw["parsed_timestamp"] = pd.to_datetime(df_raw["timestamp"], errors="coerce")
    return analyze_logs(df_raw, MODEL_PATH)


with st.sidebar:
    st.header("SIEM Controls")
    data_source = st.radio(
        "Log Source",
        ["Forensic JSONL Store (data/forensic_logs.json)", "Windows 2k Benchmark (data/Windows_2k.log)", "Upload Custom Log File"],
    )

    uploaded_file = None
    if data_source == "Upload Custom Log File":
        uploaded_file = st.file_uploader("Upload .json (JSONL) or .log/.txt", type=["json", "log", "txt"])

    st.divider()
    if data_source.startswith("Forensic JSONL Store"):
        if st.button("Simulate Brute-Force Burst (+5)", use_container_width=True):
            simulate_attack_burst(DEFAULT_LOGS_PATH, count=5)
            st.cache_data.clear()
            st.rerun()

    if st.button("Refresh & Re-Score", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

# Load selected dataset
df = pd.DataFrame()
if data_source.startswith("Forensic JSONL Store"):
    mtime = os.path.getmtime(DEFAULT_LOGS_PATH) if os.path.exists(DEFAULT_LOGS_PATH) else 0.0
    df = load_and_score_jsonl(DEFAULT_LOGS_PATH, mtime)
elif data_source.startswith("Windows 2k Benchmark"):
    if os.path.exists(DEFAULT_RAW_LOG_PATH):
        df = load_and_score_raw(DEFAULT_RAW_LOG_PATH, limit=500)
elif uploaded_file is not None:
    suffix = os.path.splitext(uploaded_file.name)[1].lower()
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(uploaded_file.getvalue())
        tmp_path = tmp.name
    try:
        if suffix == ".json":
            df = load_and_score_jsonl(tmp_path, 0.0)
        else:
            df = load_and_score_raw(tmp_path, limit=500)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

if df.empty:
    st.warning("No forensic log entries loaded. Select a dataset or upload a log file.")
    st.stop()

# Sidebar Filters
with st.sidebar:
    st.divider()
    st.subheader("Search & Filters")
    search_query = st.text_input("Search user, IP, event, or source", placeholder="e.g., root, 103.45, 4625")
    channels = sorted(df["channel"].dropna().unique().tolist())
    sel_channels = st.multiselect("Log Channels", channels, default=channels)

    severities = ["Critical", "High", "Medium", "Low"]
    avail_sev = [s for s in severities if s in df["severity"].unique()]
    sel_severities = st.multiselect("Severity", avail_sev, default=avail_sev)

    integrity_opts = sorted(df["integrity_status"].unique().tolist())
    sel_integrity = st.multiselect("Integrity Status", integrity_opts, default=integrity_opts)
    only_anomalies = st.checkbox("Show ML Anomalies / High Risk Only", value=False)

mask = (
    df["channel"].isin(sel_channels)
    & df["severity"].isin(sel_severities)
    & df["integrity_status"].isin(sel_integrity)
)
if only_anomalies:
    mask = mask & (df["is_ml_anomaly"] | (df["risk_score"] >= 55) | (df["integrity_status"] == "TAMPERED"))

if search_query.strip():
    q = search_query.strip().lower()
    text_match = (
        df["user"].astype(str).str.lower().str.contains(q, na=False)
        | df["ip"].astype(str).str.lower().str.contains(q, na=False)
        | df["event"].astype(str).str.lower().str.contains(q, na=False)
        | df["source"].astype(str).str.lower().str.contains(q, na=False)
        | df["threat_category"].astype(str).str.lower().str.contains(q, na=False)
    )
    mask = mask & text_match

filtered_df = df[mask].copy()
stats = build_summary_stats(filtered_df)

# KPI Row
k1, k2, k3, k4, k5 = st.columns(5)
k1.markdown(f'<div class="kpi-card"><div class="kpi-label">Filtered Events</div><div class="kpi-val">{stats["total_events"]}</div></div>', unsafe_allow_html=True)
k2.markdown(f'<div class="kpi-card"><div class="kpi-label">Critical / High</div><div class="kpi-val" style="color:#ef4444;">{stats["critical_count"] + stats["high_count"]}</div></div>', unsafe_allow_html=True)
k3.markdown(f'<div class="kpi-card"><div class="kpi-label">ML Anomalies</div><div class="kpi-val" style="color:#f59e0b;">{stats["anomalies_count"]}</div></div>', unsafe_allow_html=True)
k4.markdown(f'<div class="kpi-card"><div class="kpi-label">Tampered Logs</div><div class="kpi-val" style="color:#f43f5e;">{stats["tampered_count"]}</div></div>', unsafe_allow_html=True)
k5.markdown(f'<div class="kpi-card"><div class="kpi-label">Mean Risk Score</div><div class="kpi-val" style="color:#38bdf8;">{stats["avg_risk_score"]}</div></div>', unsafe_allow_html=True)

st.write("")

# Charts Row
c1, c2, c3 = st.columns([1.4, 1.0, 1.0])

with c1:
    st.subheader("Security Event Timeline")
    timeline_df = filtered_df.dropna(subset=["parsed_timestamp"]).copy()
    if not timeline_df.empty:
        fig_tl = px.scatter(
            timeline_df,
            x="parsed_timestamp",
            y="risk_score",
            color="severity",
            hover_data=["event", "user", "ip", "threat_category"],
            color_discrete_map={"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#10b981"},
            template="plotly_dark",
        )
        fig_tl.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827", font=dict(color="#e2e8f0"), height=290, margin=dict(l=20, r=20, t=15, b=20))
        st.plotly_chart(fig_tl, use_container_width=True)
    else:
        st.info("No parseable timestamps available for timeline view.")

with c2:
    st.subheader("Threat Categories")
    cat_counts = filtered_df["threat_category"].value_counts().reset_index()
    cat_counts.columns = ["threat_category", "count"]
    fig_cat = px.pie(cat_counts, names="threat_category", values="count", hole=0.45, template="plotly_dark")
    fig_cat.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827", font=dict(color="#e2e8f0"), height=290, margin=dict(l=10, r=10, t=15, b=10))
    st.plotly_chart(fig_cat, use_container_width=True)

with c3:
    st.subheader("Volume by Channel")
    chan_counts = filtered_df["channel"].value_counts().reset_index()
    chan_counts.columns = ["channel", "count"]
    fig_chan = px.bar(chan_counts, x="channel", y="count", color="channel", template="plotly_dark")
    fig_chan.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827", font=dict(color="#e2e8f0"), height=290, showlegend=False, margin=dict(l=20, r=20, t=15, b=20))
    st.plotly_chart(fig_chan, use_container_width=True)

# Explainable Incident Inspector & Forensic Table
st.subheader("Explainable Threat & Forensic Evidence Explorer")
display_cols = [
    "timestamp",
    "channel",
    "event_id",
    "event",
    "user",
    "ip",
    "risk_score",
    "severity",
    "threat_category",
    "integrity_status",
    "explanation",
]
sorted_df = filtered_df.sort_values(by=["risk_score", "timestamp"], ascending=[False, False])
st.dataframe(sorted_df[display_cols].head(300), use_container_width=True, hide_index=True)

# Report Export
st.divider()
exp1, exp2 = st.columns(2)
with exp1:
    report_md = generate_markdown_report(filtered_df)
    st.download_button(
        "Download Forensic Incident Report (Markdown)",
        data=report_md.encode("utf-8"),
        file_name="forensic_incident_report.md",
        mime="text/markdown",
        use_container_width=True,
    )
with exp2:
    csv_bytes = sorted_df[display_cols].to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download Analyzed Logs (CSV)",
        data=csv_bytes,
        file_name="analyzed_forensic_logs.csv",
        mime="text/csv",
        use_container_width=True,
    )
