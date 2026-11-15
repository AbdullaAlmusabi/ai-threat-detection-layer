"""
app.py - Streamlit Security Operations Center (SOC) Monitoring Console.
Provides real-time telemetry, risk metrics, and audit log inspection for session and tool tracking.
"""

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
import pandas as pd
import streamlit as st

from dashboard_data import daily_risk_trend, filter_interactions, session_activity_status
from database import (
    DB_NAME,
    POLICY_ACTIONS,
    RISK_LEVELS,
    create_database_backup,
    end_session,
    get_database_status,
    get_interaction_events,
    get_policy_history,
    get_risk_policy,
    get_session_summaries,
    init_db,
    save_risk_policy,
)

st.set_page_config(
    page_title="SOC Security Console | AI Guardrail",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

def load_audit_logs() -> pd.DataFrame:
    """Fetch interaction audit records from the configured SQLite database."""
    with closing(sqlite3.connect(DB_NAME)) as connection:
        return pd.read_sql_query(
            "SELECT * FROM interactions ORDER BY timestamp DESC",
            connection,
        )


def load_tool_events(interaction_id: str) -> pd.DataFrame:
    """Fetch tool execution and authorization telemetry for one interaction."""
    with closing(sqlite3.connect(DB_NAME)) as connection:
        return pd.read_sql_query(
            """
            SELECT timestamp, tool_name, tool_arguments, authorization, outcome,
                   duration_ms, error_type, error_message, result_excerpt
            FROM tool_events
            WHERE interaction_id = ?
            ORDER BY timestamp
            """,
            connection,
            params=(interaction_id,),
        )


def load_model_events(interaction_id: str) -> pd.DataFrame:
    """Fetch provider-call telemetry for one interaction."""
    with closing(sqlite3.connect(DB_NAME)) as connection:
        return pd.read_sql_query(
            """
            SELECT timestamp, model_name, outcome, duration_ms, error_type,
                   error_message, response_excerpt
            FROM model_events
            WHERE interaction_id = ?
            ORDER BY timestamp
            """,
            connection,
            params=(interaction_id,),
        )

st.title("🛡️ AI Security Operations Center (SOC)")
st.markdown("Risk policy controls, session telemetry, and interaction lifecycle auditing.")
st.markdown("---")

try:
    init_db()
    df = load_audit_logs()
    session_df = pd.DataFrame(get_session_summaries())
    current_policy = get_risk_policy()
    policy_history_df = pd.DataFrame(get_policy_history())
    database_status = get_database_status()
except (sqlite3.Error, ValueError) as error:
    st.error(f"Could not load SOC data from {DB_NAME}: {error}")
    raise RuntimeError("SOC dashboard initialization failed") from error

# --- Sidebar Controls & Filters ---
st.sidebar.header("🎛️ SOC Controls")
st.sidebar.caption("Risk policy settings are stored in the project's SQLite database.")
st.sidebar.warning("This dashboard has no login; only expose it to trusted administrators.")

with st.sidebar.form("risk_policy_form"):
    st.subheader("Risk response policy")
    policy_actor = st.text_input(
        "Change note / operator label",
        value="dashboard operator",
        help="For audit context only; the dashboard does not authenticate users.",
    )
    selected_policy = {
        risk_level: st.selectbox(
            f"{risk_level} risk action",
            options=POLICY_ACTIONS,
            index=POLICY_ACTIONS.index(current_policy[risk_level]),
            key=f"policy_{risk_level}",
        )
        for risk_level in RISK_LEVELS
    }
    save_policy = st.form_submit_button("Save risk policy")

if save_policy:
    try:
        save_risk_policy(selected_policy, changed_by=policy_actor)
        st.sidebar.success("Risk policy saved.")
        st.rerun()
    except (sqlite3.Error, ValueError) as error:
        st.sidebar.error(f"Could not save risk policy: {error}")

if st.sidebar.button("🔄 Refresh Telemetry"):
    st.rerun()

time_window = st.sidebar.selectbox(
    "Time window",
    options=("Past hour", "Past 24 hours", "Past 7 days", "Past 30 days", "All time"),
    index=1,
)
search_query = st.sidebar.text_input(
    "Search interactions",
    placeholder="ID, session, prompt, reason, tool, or error",
)

if not df.empty:
    risk_filter = st.sidebar.multiselect(
        "Filter by Risk Level",
        options=["Low", "Medium", "High"],
        default=["Low", "Medium", "High"]
    )
    all_sessions = df["session_id"].unique().tolist()
    session_filter = st.sidebar.multiselect(
        "Filter by Session ID",
        options=all_sessions,
        default=all_sessions
    )
else:
    risk_filter = ["Low", "Medium", "High"]
    session_filter = []

window_durations = {
    "Past hour": timedelta(hours=1),
    "Past 24 hours": timedelta(days=1),
    "Past 7 days": timedelta(days=7),
    "Past 30 days": timedelta(days=30),
}
window_end = datetime.now(timezone.utc)
window_start = (
    window_end - window_durations[time_window]
    if time_window != "All time"
    else None
)
filtered_records = filter_interactions(
    df.to_dict("records"),
    start_time=window_start,
    end_time=window_end if window_start else None,
    risk_levels=risk_filter,
    session_ids=session_filter,
    query=search_query,
)
filtered_df = pd.DataFrame(filtered_records, columns=df.columns)
filtered_session_ids = set(filtered_df["session_id"].tolist()) if not filtered_df.empty else set()
visible_sessions = (
    session_df[session_df["session_id"].isin(filtered_session_ids)].copy()
    if not session_df.empty
    else session_df
)
if not visible_sessions.empty:
    visible_sessions["activity_status"] = visible_sessions.apply(
        lambda record: session_activity_status(record.to_dict()), axis=1
    )

total_requests = len(filtered_df)
high_risks = len(filtered_df[filtered_df["risk_level"] == "High"]) if not filtered_df.empty else 0
medium_risks = len(filtered_df[filtered_df["risk_level"] == "Medium"]) if not filtered_df.empty else 0
low_risks = len(filtered_df[filtered_df["risk_level"] == "Low"]) if not filtered_df.empty else 0
blocked_requests = len(filtered_df[filtered_df["outcome"] == "blocked"]) if not filtered_df.empty else 0
failed_requests = len(filtered_df[filtered_df["outcome"] == "failed"]) if not filtered_df.empty else 0

col1, col2, col3, col4, col5 = st.columns(5)
with col1:
    st.metric(label="Total Inspected Requests", value=total_requests)
with col2:
    st.metric(label="High-Risk Requests", value=high_risks)
with col3:
    st.metric(label="Blocked Requests", value=blocked_requests)
with col4:
    st.metric(
        label="Sessions",
        value=len(visible_sessions),
        delta=(
            f"{int((visible_sessions['activity_status'] == 'Active').sum())} active"
            if not visible_sessions.empty
            else "0 active"
        ),
    )
with col5:
    st.metric(label="Failed Requests", value=failed_requests)

st.markdown("---")
st.subheader("Risk distribution")
st.caption(
    f"{time_window} — Low: {low_risks} · Medium: {medium_risks} · High: {high_risks}"
)

trend_records = daily_risk_trend(filtered_records)
if trend_records:
    trend_df = pd.DataFrame(trend_records).set_index("date")
    st.line_chart(trend_df)
else:
    st.info("No interactions in this time window for a trend chart.")

st.subheader("Session overview")
if visible_sessions.empty:
    st.info("No sessions yet. Run `py main.py` to generate telemetry.")
else:
    st.dataframe(
        visible_sessions,
        use_container_width=True,
        hide_index=True,
        column_config={
            "session_id": "Session ID",
            "started_at": "Started (UTC)",
            "last_activity_at": "Last Activity (UTC)",
            "ended_at": "Ended (UTC)",
            "activity_status": "Activity",
            "interaction_count": "All-time Interactions",
            "low_count": "Low",
            "medium_count": "Medium",
            "high_count": "High",
            "blocked_count": "Blocked",
            "tool_event_count": "Tool Decisions",
        },
    )
    active_sessions = visible_sessions[
        visible_sessions["ended_at"].isna()
    ]["session_id"].tolist()
    if active_sessions:
        with st.expander("Session lifecycle controls"):
            session_to_close = st.selectbox(
                "End an open session",
                options=active_sessions,
            )
            confirm_end_session = st.checkbox(
                "I understand this closes the selected session permanently."
            )
            if st.button("End selected session", disabled=not confirm_end_session):
                try:
                    end_session(session_to_close)
                    st.success(f"Session {session_to_close} ended.")
                    st.rerun()
                except (sqlite3.Error, ValueError) as error:
                    st.error(f"Could not end session: {error}")

# --- Audit Log Explorer ---
st.subheader("📋 Interaction audit trail")

if filtered_df.empty:
    st.info("No audit logs match the selected filters.")
else:
    st.dataframe(
        filtered_df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "id": "Interaction UUID",
            "session_id": "Session ID",
            "timestamp": "Timestamp (UTC)",
            "prompt_excerpt": "Sanitized Prompt Excerpt",
            "risk_level": "Risk Evaluation",
            "alert_reason": "Security Justification",
            "tool_name": "Invoked Tool",
            "tool_arguments": "Redacted Tool Arguments",
            "policy_action": "Configured Action",
            "outcome": "Pipeline Decision",
            "model_name": "Model",
            "duration_ms": "Duration (ms)",
            "error_type": "Error Type",
            "error_message": "Redacted Error",
            "response_excerpt": "Redacted Response Excerpt",
        }
    )

    st.download_button(
        "Download filtered interactions (CSV)",
        data=filtered_df.to_csv(index=False).encode("utf-8"),
        file_name="interaction-audit.csv",
        mime="text/csv",
    )
    st.download_button(
        "Download filtered interactions (JSON)",
        data=filtered_df.to_json(orient="records", indent=2, force_ascii=False),
        file_name="interaction-audit.json",
        mime="application/json",
    )
    
    st.markdown("### 🔍 Interaction detail")
    selected_id = st.selectbox("Select Interaction UUID for Deep Dive", options=filtered_df["id"].tolist())
    
    if selected_id:
        record = filtered_df[filtered_df["id"] == selected_id].iloc[0]
        
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown(f"**Session ID:** `{record['session_id']}`")
            st.markdown(f"**Timestamp:** `{record['timestamp']}`")
            st.markdown(f"**Risk Level:** `{record['risk_level']}`")
            st.markdown(f"**Policy Action:** `{record['policy_action']}`")
            st.markdown(f"**Pipeline Decision:** `{record['outcome']}`")
            st.markdown(f"**Model:** `{record['model_name']}`")
            st.markdown(f"**Total Duration:** `{record['duration_ms']}` ms")
            st.markdown(f"**Tool:** `{record['tool_name'] if pd.notna(record['tool_name']) else 'None'}`")
        with col_b:
            st.markdown("**Security Evaluation Reason:**")
            st.info(record['alert_reason'])
            if pd.notna(record["error_type"]):
                st.error(
                    f"{record['error_type']}: {record['error_message']}"
                )
            if pd.notna(record['tool_arguments']):
                st.markdown("**Redacted Tool Arguments:**")
                st.code(str(record['tool_arguments']), language="text")
            
        st.markdown(f"**Captured Prompt Excerpt:**")
        st.code(record['prompt_excerpt'], language="text")
        if pd.notna(record["response_excerpt"]):
            st.markdown("**Redacted response excerpt:**")
            st.code(record["response_excerpt"], language="text")
        model_events = load_model_events(selected_id)
        if not model_events.empty:
            st.markdown("**Model/provider calls:**")
            st.dataframe(model_events, use_container_width=True, hide_index=True)
        tool_events = load_tool_events(selected_id)
        if not tool_events.empty:
            st.markdown("**Tool authorization events:**")
            st.dataframe(tool_events, use_container_width=True, hide_index=True)
        interaction_events = pd.DataFrame(get_interaction_events(selected_id))
        if not interaction_events.empty:
            st.markdown("**Interaction lifecycle:**")
            st.dataframe(interaction_events, use_container_width=True, hide_index=True)

st.markdown("---")
st.subheader("Risk policy change history")
if policy_history_df.empty:
    st.info("No risk policy changes have been recorded.")
else:
    st.dataframe(policy_history_df, use_container_width=True, hide_index=True)

with st.expander("Database status and safe exports"):
    st.write(f"**Database:** `{database_status['path']}`")
    st.write(f"**SQLite quick check:** {database_status['integrity']}")
    st.write(f"**File size:** {database_status['size_bytes']:,} bytes")
    st.write(f"**Latest interaction:** {database_status['latest_interaction_at'] or 'None'}")
    st.json({
        key: value
        for key, value in database_status.items()
        if key.endswith("_count")
    })
    if "database_backup" not in st.session_state:
        st.session_state["database_backup"] = None
    if st.button("Prepare SQLite backup snapshot"):
        try:
            st.session_state["database_backup"] = create_database_backup()
        except (OSError, sqlite3.Error) as error:
            st.error(f"Could not create database snapshot: {error}")
    if st.session_state["database_backup"] is not None:
        st.download_button(
            "Download SQLite database snapshot",
            data=st.session_state["database_backup"],
            file_name="security-logs-backup.db",
            mime="application/vnd.sqlite3",
        )

st.caption(
    "Audit excerpts are redacted; policy and interaction lifecycle changes are recorded. "
    "Dashboard access is not authenticated, and local SQLite file access is not restricted."
)