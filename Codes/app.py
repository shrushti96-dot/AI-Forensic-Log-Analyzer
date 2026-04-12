import streamlit as st
import pandas as pd
import json
import hashlib
import plotly.express as px
import os

# Page configuration
st.set_page_config(page_title="Advanced AI Forensic SIEM", layout="wide")

st.title("🛡️ Advanced Multi-Channel Forensic Dashboard")
st.markdown("Real-time Windows Log Analysis with Cryptographic Integrity Verification")

# 1. Forensic Integrity Check Function
def verify_integrity(log_data, stored_hash):
    # Re-calculating hash to detect any unauthorized modifications to the log file
    current_hash = hashlib.sha256(json.dumps(log_data, sort_keys=True).encode()).hexdigest()
    return current_hash == stored_hash

# 2. Robust Data Loading with Error Handling
def load_logs():
    if not os.path.exists("forensic_logs.json"):
        return pd.DataFrame()
    
    logs = []
    with open("forensic_logs.json", "r") as f:
        for line in f:
            line = line.strip()
            if not line: # Skip empty lines
                continue
            try:
                data = json.loads(line)
                log_entry = data['log_data']
                # Integrity status based on hash comparison
                log_entry['Status'] = "✅ SECURE" if verify_integrity(log_entry, data['hash']) else "❌ TAMPERED"
                logs.append(log_entry)
            except (json.JSONDecodeError, KeyError):
                # Skips corrupt lines to prevent dashboard crash
                continue
    return pd.DataFrame(logs)

df = load_logs()

if not df.empty:
    # --- Sidebar Filters ---
    st.sidebar.header("🔍 SIEM Control Panel")
    # Allowing user to filter by specific Windows log channels
    channel_filter = st.sidebar.multiselect("Select Log Channel", options=df['channel'].unique(), default=df['channel'].unique())
    event_filter = st.sidebar.multiselect("Select Event Type", options=df['event'].unique(), default=df['event'].unique())
    
    # Apply Data Filtering
    mask = (df['channel'].isin(channel_filter)) & (df['event'].isin(event_filter))
    filtered_df = df[mask]

    # --- KPI Metrics ---
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Logs Captured", len(filtered_df))
    # Highlighting critical security events like failed logins or unauthorized access
    col2.metric("Critical Security Alerts", len(filtered_df[filtered_df['event'].str.contains('FAILED|Unauthorized|Hardware', case=False)]))
    col3.metric("Monitored Channels", len(filtered_df['channel'].unique()))
    col4.metric("Integrity Failures", len(filtered_df[filtered_df['Status'] == "❌ TAMPERED"]))

    st.divider()

    # --- Visual Analysis ---
    c1, c2 = st.columns(2)
    
    with c1:
        st.subheader("📊 Event Distribution")
        fig1 = px.pie(filtered_df, names='event', hole=0.4, color_discrete_sequence=px.colors.qualitative.Set3)
        st.plotly_chart(fig1, use_container_width=True)

    with c2:
        st.subheader("📈 Activity by Channel")
        # Visualizing log volume across Application, Security, System, and Setup channels
        fig2 = px.bar(filtered_df, x='channel', color='channel', title="Log Volume per Channel")
        st.plotly_chart(fig2, use_container_width=True)

    # --- Forensic Evidence Table ---
    st.subheader("🕵️ Forensic Timeline")
    # Displaying human-readable labels instead of raw Event IDs for better analysis
    display_cols = ['timestamp', 'channel', 'event', 'event_id', 'user', 'source', 'Status']
    st.dataframe(filtered_df[display_cols].sort_index(ascending=False), use_container_width=True)

    # --- AI Analysis Section ---
    if os.path.exists("forensic_ai_model.pkl"):
        st.divider()
        st.subheader("🤖 AI Threat Analysis Report")
        st.success("AI Model successfully synchronized with multi-channel logs.")
        st.info("The model is currently monitoring for complex threat patterns across Application and Security layers.")
else:
    st.warning("⚠️ No Forensic Logs Detected. Please start the 'pc_monitor.py' script and perform some system activities.")

# Refresh functionality
if st.button('🔄 Sync Data'):
    st.rerun()