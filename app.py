"""
app.py - Streamlit Security Operations Center (SOC) Monitoring Console.
Provides real-time telemetry, risk metrics, and audit log inspection for the AI Threat Detection Layer.
"""

import sqlite3
import pandas as pd
import streamlit as st
from datetime import datetime

# Page Configuration
st.set_page_config(
    page_title="SOC Security Console | AI Guardrail",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Database Connection Helper
DB_PATH = "database/security_logs.db"

def load_audit_logs() -> pd.DataFrame:
    """Fetches all audit logs from the SQLite database into a Pandas DataFrame."""
    try:
        conn = sqlite3.connect(DB_PATH)
        # Assuming your table is named 'audit_logs' based on standard schema design
        query = "SELECT * FROM audit_logs ORDER BY timestamp DESC"
        df = pd.read_sql(query, conn)
        conn.close()
        return df
    except Exception as e:
        # Return an empty DataFrame with expected columns if table/DB doesn't exist yet
        return pd.DataFrame(columns=["id", "timestamp", "risk_level", "prompt", "tool_name", "reasons"])

# --- Dashboard Header ---
st.title("🛡️ AI Security Operations Center (SOC)")
st.markdown("Real-time telemetry, threat inspection monitoring, and immutable audit logging for LLM workflows.")
st.markdown("---")

# Load data
df = load_audit_logs()

# --- Sidebar Controls & Filters ---
st.sidebar.header("🎛️ SOC Controls")
st.sidebar.markdown("Filter and inspect live pipeline telemetry.")

refresh_button = st.sidebar.button("🔄 Refresh Telemetry")

if not df.empty:
    risk_filter = st.sidebar.multiselect(
        "Filter by Risk Level",
        options=["Low", "Medium", "High"],
        default=["Low", "Medium", "High"]
    )
    
    # Apply filtering
    filtered_df = df[df["risk_level"].isin(risk_filter)]
else:
    filtered_df = df

# --- Main Metrics Row ---
col1, col2, col3, col4 = st.columns(4)

total_requests = len(df)
high_risks = len(df[df["risk_level"] == "High"]) if not df.empty else 0
medium_risks = len(df[df["risk_level"] == "Medium"]) if not df.empty else 0
low_risks = len(df[df["risk_level"] == "Low"]) if not df.empty else 0

with col1:
    st.metric(label="Total Inspected Requests", value=total_requests)
with col2:
    st.metric(label="High-Risk Blocks", value=high_risks, delta=f"-{high_risks}" if high_risks > 0 else "0", delta_color="inverse")
with col3:
    st.metric(label="Medium-Risk Warnings", value=medium_risks)
with col4:
    st.metric(label="Low-Risk (Clean)", value=low_risks)

st.markdown("---")

# --- Audit Log Explorer ---
st.subheader("📋 Real-Time Immutable Audit Trail")

if filtered_df.empty:
    st.info("No security audit logs found in `database/security_logs.db`. Run `py main.py` to generate test telemetry.")
else:
    # Color code risk levels for readability in the table or dataframe display
    st.dataframe(
        filtered_df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "id": "Interaction UUID",
            "timestamp": "Timestamp (UTC)",
            "risk_level": "Risk Evaluation",
            "prompt": "Sanitized Prompt",
            "tool_name": "Target Tool",
            "reasons": "Security Justification / Reason"
        }
    )
    
    # --- Detailed Inspection Inspector ---
    st.markdown("### 🔍 Single Interaction Inspector")
    selected_id = st.selectbox("Select Interaction UUID for Deep Dive", options=filtered_df["id"].tolist())
    
    if selected_id:
        record = filtered_df[filtered_df["id"] == selected_id].iloc[0]
        
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown(f"**Timestamp:** `{record['timestamp']}`")
            st.markdown(f"**Risk Level:** `{record['risk_level']}`")
            st.markdown(f"**Invoked Tool:** `{record['tool_name'] if record['tool_name'] else 'None'}`")
        with col_b:
            st.markdown(f"**Security Evaluation Reason:**")
            st.info(record['reasons'])
            
        st.markdown(f"**Captured Prompt Excerpt:**")
        st.code(record['prompt'], language="text")

# --- Footer Info ---
st.markdown("---")
st.caption("AI Threat Detection & Guardrail Layer — Sprint 2 SOC Console Active.")