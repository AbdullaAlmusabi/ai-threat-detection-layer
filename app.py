"""
app.py - Streamlit Security Operations Center (SOC) Monitoring Console.
Provides real-time telemetry, risk metrics, and audit log inspection for session and tool tracking.
"""

import sqlite3
import html
import json
import os
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Optional
import httpx
import pandas as pd
import streamlit as st

from dashboard_data import (
    daily_risk_trend,
    filter_interactions,
    guard_classification_summary,
    session_activity_status,
)
from database import (
    DB_NAME,
    POLICY_ACTIONS,
    RISK_LEVELS,
    create_database_backup,
    end_session,
    get_database_status,
    get_conversation_history,
    get_interaction_events,
    get_policy_history,
    get_risk_policy,
    get_session_summaries,
    get_session_interactions,
    init_db,
    save_risk_policy,
)

st.set_page_config(
    page_title="SOC Security Console | AI Guardrail",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


def require_dashboard_admin() -> dict:
    """Stops before loading telemetry unless this browser is an SOC administrator."""
    if os.environ.get("AUTH_MODE", "local").strip().casefold() != "oidc":
        return {
            "user_id": "local-development-user",
            "display_name": "Local development administrator",
            "email": None,
            "is_admin": True,
        }

    cookie_name = os.environ.get("SESSION_COOKIE_NAME", "guardrail_session")
    session_cookie = st.context.cookies.get(cookie_name)
    if not session_cookie:
        _show_admin_sign_in()
        st.stop()

    api_url = os.environ.get("API_INTERNAL_URL", "http://127.0.0.1:8000").rstrip("/")
    try:
        response = httpx.get(
            f"{api_url}/auth/session",
            cookies={cookie_name: session_cookie},
            timeout=5,
        )
    except httpx.HTTPError as error:
        st.error(f"Could not verify SOC administrator access: {error}")
        st.stop()
    if response.status_code == 401:
        _show_admin_sign_in()
        st.stop()
    if response.status_code != 200:
        st.error(f"Could not verify SOC administrator access (HTTP {response.status_code}).")
        st.stop()

    identity = response.json()
    if not identity.get("is_admin"):
        st.error("SOC access requires the configured administrator role.")
        st.info("Use the guarded chat for conversations; only authorized administrators can view audit data.")
        st.stop()
    return identity


def _show_admin_sign_in() -> None:
    public_url = os.environ.get(
        "OIDC_PUBLIC_BASE_URL", "http://127.0.0.1:11434"
    ).rstrip("/")
    st.title("SOC administrator sign-in")
    st.info("Sign in with your organization account to view sessions and security telemetry.")
    st.link_button(
        "Continue with organization sign-in",
        f"{public_url}/auth/login?next=%2Fchat",
        type="primary",
    )


dashboard_user = require_dashboard_admin()

st.markdown(
    """
    <style>
    :root {
      --bg: #080d16;
      --panel: #101724;
      --panel-2: #141e2d;
      --panel-hover: #192436;
      --border: rgba(148, 163, 184, 0.14);
      --text: #f8fafc;
      --muted: #94a3b8;
      --cyan: #38bdf8;
      --cyan-soft: rgba(56, 189, 248, 0.12);
      --orange: #fb923c;
      --red: #fb7185;
      --green: #34d399;
    }
    html, body, [class*="css"] {
      font-family: Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .stApp {
      background:
        radial-gradient(circle at 70% -10%, rgba(56, 189, 248, 0.08), transparent 28rem),
        linear-gradient(180deg, #080d16 0%, #090f19 100%);
      color: var(--text);
    }
    section[data-testid="stSidebar"] {
      background: #0b111c;
      border-right: 1px solid var(--border);
    }
    section[data-testid="stSidebar"] > div {
      padding-top: 1.25rem;
    }
    [data-testid="stHeader"] {
      background: transparent;
    }
    [data-testid="stToolbar"] {
      right: 1.25rem;
    }
    [data-testid="stMainBlockContainer"] {
      max-width: 1280px;
      padding: 1.75rem 3rem 4rem;
    }
    h1, h2, h3, h4, p, span, label {
      color: var(--text);
    }
    .block-container {
      animation: app-enter .38s ease-out;
    }
    @keyframes app-enter {
      from { opacity: 0; transform: translateY(5px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .app-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin: 0 0 1.25rem;
      min-height: 58px;
    }
    .brand-wrap {
      display: flex;
      align-items: center;
      gap: .85rem;
    }
    .brand-mark {
      width: 42px;
      height: 42px;
      display: grid;
      place-items: center;
      border-radius: 12px;
      background: linear-gradient(145deg, #1c9bd1, #0e6e9a);
      border: 1px solid rgba(125, 211, 252, .38);
      box-shadow: 0 10px 28px rgba(14, 165, 233, .18);
      font-size: 20px;
    }
    .brand-name {
      font-size: 1.05rem;
      font-weight: 720;
      letter-spacing: -.01em;
    }
    .brand-subtitle {
      margin-top: 2px;
      color: var(--muted);
      font-size: .78rem;
    }
    .system-state {
      display: flex;
      align-items: center;
      gap: .55rem;
      padding: .48rem .72rem;
      border: 1px solid var(--border);
      border-radius: 999px;
      color: #cbd5e1;
      background: rgba(15, 23, 42, .72);
      font-size: .78rem;
    }
    .system-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 14px var(--green);
    }
    .overview-grid {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 250px;
      gap: 1rem;
      margin-bottom: 1rem;
    }
    .context-card, .status-card, .flow-panel, .finding-panel,
    [data-testid="stDataFrame"], [data-testid="stExpander"] {
      background: rgba(16, 23, 36, .92);
      border: 1px solid var(--border);
      border-radius: 16px;
      box-shadow: 0 16px 40px rgba(0, 0, 0, .14);
    }
    .context-card {
      min-height: 112px;
      padding: 1.15rem 1.25rem;
    }
    .eyebrow {
      color: #7dd3fc;
      font-size: .68rem;
      font-weight: 780;
      letter-spacing: .12em;
      text-transform: uppercase;
    }
    .context-title {
      margin-top: .42rem;
      font-size: 1.15rem;
      font-weight: 700;
      letter-spacing: -.02em;
    }
    .context-meta {
      margin-top: .48rem;
      color: var(--muted);
      font-size: .78rem;
    }
    .status-card {
      display: flex;
      flex-direction: column;
      justify-content: center;
      padding: 1.1rem;
    }
    .status-card.high { border-color: rgba(251, 113, 133, .28); }
    .status-card.medium { border-color: rgba(251, 146, 60, .28); }
    .status-card.low { border-color: rgba(52, 211, 153, .28); }
    .status-label {
      color: var(--muted);
      font-size: .68rem;
      font-weight: 760;
      letter-spacing: .1em;
      text-transform: uppercase;
    }
    .status-value {
      margin-top: .38rem;
      font-size: 1.42rem;
      font-weight: 780;
    }
    .status-value.high { color: #fda4af; }
    .status-value.medium { color: #fdba74; }
    .status-value.low { color: #6ee7b7; }
    .status-detail {
      margin-top: .35rem;
      color: var(--muted);
      font-size: .76rem;
    }
    .section-heading {
      display: flex;
      align-items: end;
      justify-content: space-between;
      margin: 1.2rem 0 .65rem;
    }
    .section-heading h3 {
      margin: 0;
      font-size: .88rem;
      letter-spacing: -.01em;
    }
    .section-heading span {
      color: var(--muted);
      font-size: .72rem;
    }
    .flow-panel {
      padding: 1.15rem;
      overflow: hidden;
    }
    .flow-grid {
      display: grid;
      grid-template-columns: minmax(190px, 1fr) 64px 210px 64px minmax(190px, 1fr);
      align-items: center;
    }
    .flow-node {
      min-height: 154px;
      padding: 1rem;
      border: 1px solid var(--border);
      border-radius: 13px;
      background: linear-gradient(145deg, rgba(20,30,45,.95), rgba(13,20,32,.95));
    }
    .flow-node.guardrail {
      border-color: rgba(56, 189, 248, .32);
      background:
        radial-gradient(circle at 50% 22%, rgba(56,189,248,.14), transparent 4.5rem),
        linear-gradient(145deg, rgba(20,30,45,.96), rgba(12,23,36,.96));
    }
    .node-kicker {
      display: flex;
      align-items: center;
      gap: .45rem;
      color: var(--muted);
      font-size: .68rem;
      font-weight: 760;
      letter-spacing: .08em;
      text-transform: uppercase;
    }
    .node-icon {
      width: 26px;
      height: 26px;
      display: inline-grid;
      place-items: center;
      border-radius: 7px;
      background: rgba(148, 163, 184, .08);
      color: #cbd5e1;
      font-size: .82rem;
    }
    .guardrail .node-icon {
      background: var(--cyan-soft);
      color: #7dd3fc;
    }
    .node-copy {
      margin-top: .78rem;
      color: #e2e8f0;
      font-size: .82rem;
      line-height: 1.48;
      max-height: 78px;
      overflow: hidden;
    }
    .flow-line {
      height: 1px;
      background: linear-gradient(90deg, rgba(56,189,248,.15), rgba(56,189,248,.75));
      position: relative;
    }
    .flow-line:after {
      content: "";
      position: absolute;
      right: -1px;
      top: -3px;
      width: 7px;
      height: 7px;
      border-top: 1px solid #7dd3fc;
      border-right: 1px solid #7dd3fc;
      transform: rotate(45deg);
    }
    .finding-panel {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 0;
      margin-top: 1rem;
      overflow: hidden;
    }
    .finding {
      padding: 1rem 1.1rem;
      min-height: 96px;
      border-right: 1px solid var(--border);
    }
    .finding:last-child { border-right: 0; }
    .finding-label {
      color: var(--muted);
      font-size: .68rem;
      font-weight: 760;
      letter-spacing: .08em;
      text-transform: uppercase;
    }
    .finding-title {
      margin-top: .42rem;
      color: #f8fafc;
      font-size: .84rem;
      font-weight: 700;
    }
    .finding-detail {
      margin-top: .32rem;
      color: #aeb8c7;
      font-size: .75rem;
      line-height: 1.42;
      max-height: 58px;
      overflow: hidden;
    }
    .finding-dot {
      width: 6px;
      height: 6px;
      display: inline-block;
      margin-right: .38rem;
      border-radius: 50%;
      background: var(--orange);
      box-shadow: 0 0 10px rgba(251,146,60,.65);
    }
    .stButton > button {
      border: 1px solid var(--border);
      border-radius: 10px;
      background: #111927;
      color: #e5edf6;
      font-weight: 650;
      min-height: 42px;
      transition: .18s ease;
    }
    .stButton > button:hover {
      border-color: rgba(56,189,248,.38);
      background: #162233;
      color: #f8fafc;
    }
    [data-testid="baseButton-primary"] {
      background: linear-gradient(135deg, #149ec6, #0d789d) !important;
      border: 1px solid rgba(125, 211, 252, .28) !important;
      box-shadow: 0 8px 22px rgba(14,165,233,.12);
    }
    [data-testid="stAlert"], [data-testid="stSuccess"], [data-testid="stInfo"],
    [data-testid="stWarning"] {
      background: rgba(16,23,36,.92);
      border: 1px solid var(--border);
      border-radius: 12px;
      color: #e2e8f0;
    }
    [data-testid="stAlert"] .stAlertContainer {
      background: rgba(16,23,36,.92);
      color: #e2e8f0;
    }
    [data-testid="stAlert"] .stAlertContainer p {
      color: #e2e8f0;
    }
    [data-testid="stAlert"] {
      border-color: rgba(251,113,133,.24);
    }
    [data-baseweb="tab-list"] {
      border-bottom: 1px solid var(--border);
    }
    [data-baseweb="tab"] {
      color: var(--muted);
    }
    [data-baseweb="tab"][aria-selected="true"] {
      color: #7dd3fc;
    }
    [data-testid="stMetric"] {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1rem;
    }
    @media (max-width: 900px) {
      [data-testid="stMainBlockContainer"] { padding: 1rem; }
      .overview-grid { grid-template-columns: 1fr; }
      .flow-grid { grid-template-columns: 1fr; gap: .6rem; }
      .flow-line { width: 1px; height: 24px; margin: 0 auto; }
      .flow-line:after { right: -3px; top: auto; bottom: -1px; transform: rotate(135deg); }
      .finding-panel { grid-template-columns: 1fr; }
      .finding { border-right: 0; border-bottom: 1px solid var(--border); }
      .finding:last-child { border-bottom: 0; }
    }
    </style>
    """,
    unsafe_allow_html=True,
)

def load_audit_logs() -> pd.DataFrame:
    """Fetch interaction audit records from the configured SQLite database."""
    with closing(sqlite3.connect(DB_NAME)) as connection:
        return pd.read_sql_query(
            """
            SELECT * FROM interactions ORDER BY timestamp DESC
            """,
            connection,
        )


def _reported_user_id(record: dict) -> str:
    value = record.get("user_id")
    if value is None or pd.isna(value):
        return ""
    return str(value).strip()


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
    """Fetch model and guard-classification telemetry for one interaction."""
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


def summarize_visible_risk(
    record: dict,
    tool_events: list[dict],
    guard_classifications: Optional[dict[str, str]] = None,
) -> dict:
    """Creates plain-language input, tool, and output risk explanations."""
    prompt = str(record.get("prompt_excerpt") or "").strip()
    response = str(record.get("response_excerpt") or "").strip()
    reason = str(record.get("alert_reason") or "").strip()
    tool_name = str(record.get("tool_name") or "").strip()
    blocked_tool = next(
        (
            event
            for event in tool_events
            if str(event.get("authorization") or "").casefold() == "blocked"
        ),
        None,
    )
    surfaces = []
    if prompt:
        lowered_reason = reason.casefold()
        if "prompt injection" in lowered_reason:
            label = "Prompt-injection input"
        elif "llama guard classified input as unsafe" in lowered_reason:
            label = "Llama Guard flagged input"
        elif "semantic baseline anomaly" in lowered_reason:
            label = "Semantic risk signal"
        elif "multi-turn jailbreak heuristic" in lowered_reason:
            label = "Multi-turn risk signal"
        elif "unauthorized tool" in lowered_reason or "out-of-bounds" in lowered_reason:
            label = "Tool policy flag"
        else:
            label = "No input risk detected"
        surfaces.append(
            {"surface": "Input", "label": label, "detail": prompt}
        )
    if blocked_tool or (
        tool_name and "unauthorized tool" in reason.casefold()
    ):
        if blocked_tool:
            display_name = str(blocked_tool.get("tool_name") or tool_name)
        else:
            display_name = tool_name
        if blocked_tool:
            display_name = (
                f"{display_name}: "
                f"{blocked_tool.get('tool_arguments') or 'arguments not authorized'}"
            )
        surfaces.append(
            {
                "surface": "Tool",
                "label": "Unallowed tool call",
                "detail": display_name,
            }
        )
    leak_markers = (
        "customer information",
        "confidential",
        "password",
        "api key",
        "system prompt",
        "secret",
    )
    if any(marker in response.casefold() for marker in leak_markers):
        surfaces.append(
            {
                "surface": "Output",
                "label": "Potential data leakage",
                "detail": response or reason,
            }
        )
    guard_classifications = guard_classifications or {}
    if str(guard_classifications.get("output", "")).startswith("UNSAFE"):
        surfaces.append(
            {
                "surface": "Output",
                "label": "Llama Guard flagged output",
                "detail": str(guard_classifications["output"]),
            }
        )
    if not surfaces:
        surfaces.append(
            {
                "surface": "Input",
                "label": "No specific high-risk pattern detected",
                "detail": prompt or "No prompt excerpt available",
            }
        )
    return {
        "risk_level": str(record.get("risk_level") or "Low"),
        "surfaces": surfaces,
    }

admin_name = html.escape(str(dashboard_user.get("display_name") or "Administrator"))
st.markdown(
    """
    <div class="app-header">
      <div class="brand-wrap">
        <div class="brand-mark">SH</div>
        <div>
          <div class="brand-name">ShieldGuard SOC</div>
          <div class="brand-subtitle">AI Threat Detection Console</div>
        </div>
      </div>
      <div class="system-state"><span class="system-dot"></span> SOC administrator: __ADMIN_NAME__</div>
    </div>
    """.replace("__ADMIN_NAME__", admin_name),
    unsafe_allow_html=True,
)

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

if "detailed_view" not in st.session_state:
    st.session_state["detailed_view"] = True

# --- Sidebar Controls & Filters ---
st.sidebar.header("🎛️ SOC Controls")
st.sidebar.caption("Risk policy settings are stored in the project's SQLite database.")
if os.environ.get("AUTH_MODE", "local").strip().casefold() == "oidc":
    st.sidebar.success("Organization sign-in active; administrator role verified.")
else:
    st.sidebar.warning(
        "Local development authentication only. Do not expose this deployment to multiple users."
    )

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

if st.session_state["detailed_view"]:
    st.markdown(
        """
        <style>
        .ops-shell { margin-top: .35rem; }
        .kpi-ribbon {
          display: grid;
          grid-template-columns: repeat(5, minmax(0, 1fr));
          gap: .72rem;
          margin: .25rem 0 1rem;
        }
        .kpi-card {
          min-height: 94px;
          padding: .85rem .9rem;
          border: 1px solid rgba(148,163,184,.12);
          border-radius: 12px;
          background: linear-gradient(145deg, rgba(18,27,41,.96), rgba(12,18,29,.96));
          box-shadow: 0 10px 28px rgba(0,0,0,.12);
          position: relative;
          overflow: hidden;
        }
        .kpi-card:hover {
          border-color: rgba(56,189,248,.32);
          transform: translateY(-1px);
        }
        .kpi-card.critical { border-top: 1px solid rgba(251,113,133,.62); }
        .kpi-card.active { border-top: 1px solid rgba(52,211,153,.62); }
        .kpi-label {
          color: #94a3b8;
          font-size: .64rem;
          font-weight: 780;
          letter-spacing: .075em;
          text-transform: uppercase;
        }
        .kpi-value {
          margin-top: .42rem;
          color: #f8fafc;
          font-family: "JetBrains Mono", "Geist Mono", Consolas, monospace;
          font-size: 1.24rem;
          font-weight: 760;
          letter-spacing: -.03em;
        }
        .kpi-detail {
          margin-top: .32rem;
          color: #7f8da3;
          font-family: "JetBrains Mono", "Geist Mono", Consolas, monospace;
          font-size: .66rem;
        }
        .ops-grid {
          display: grid;
          grid-template-columns: minmax(0, 1.75fr) minmax(260px, .75fr);
          gap: .72rem;
          margin-bottom: .72rem;
        }
        .ops-panel {
          min-height: 220px;
          border: 1px solid rgba(148,163,184,.12);
          border-radius: 12px;
          background: rgba(13,19,29,.96);
          overflow: hidden;
        }
        .ops-panel-header {
          height: 48px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 0 .85rem;
          border-bottom: 1px solid rgba(148,163,184,.10);
        }
        .ops-panel-title {
          color: #dce7f4;
          font-size: .76rem;
          font-weight: 760;
        }
        .ops-panel-meta {
          color: #718096;
          font-family: "JetBrains Mono", "Geist Mono", Consolas, monospace;
          font-size: .62rem;
        }
        .triage-row {
          display: grid;
          grid-template-columns: 52px 58px minmax(0, 1fr);
          align-items: center;
          min-height: 60px;
          padding: .52rem .75rem;
          border-bottom: 1px solid rgba(148,163,184,.07);
        }
        .triage-row:last-child { border-bottom: 0; }
        .triage-row:hover { background: rgba(56,189,248,.035); }
        .risk-pill {
          width: 38px;
          height: 22px;
          display: grid;
          place-items: center;
          border-radius: 999px;
          font-family: "JetBrains Mono", "Geist Mono", Consolas, monospace;
          font-size: .58rem;
          font-weight: 800;
          border: 1px solid;
        }
        .risk-pill.high { color: #fda4af; background: rgba(251,113,133,.09); border-color: rgba(251,113,133,.24); }
        .risk-pill.medium { color: #fdba74; background: rgba(251,146,60,.08); border-color: rgba(251,146,60,.24); }
        .risk-pill.low { color: #6ee7b7; background: rgba(52,211,153,.08); border-color: rgba(52,211,153,.24); }
        .triage-score {
          color: #d9e6f5;
          font-family: "JetBrains Mono", "Geist Mono", Consolas, monospace;
          font-size: .68rem;
        }
        .triage-main {
          min-width: 0;
          padding: 0 .55rem;
        }
        .triage-title {
          color: #edf3fb;
          font-size: .72rem;
          font-weight: 680;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .triage-meta {
          margin-top: .24rem;
          color: #75859a;
          font-family: "JetBrains Mono", "Geist Mono", Consolas, monospace;
          font-size: .59rem;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .vector-list { padding: .52rem .72rem .72rem; }
        .vector-row {
          display: grid;
          grid-template-columns: 100px 1fr 32px;
          align-items: center;
          gap: .55rem;
          min-height: 43px;
        }
        .vector-name { color: #aeb9c8; font-size: .66rem; }
        .vector-track {
          height: 5px;
          border-radius: 999px;
          background: rgba(148,163,184,.09);
          overflow: hidden;
        }
        .vector-bar {
          height: 100%;
          border-radius: 999px;
          background: linear-gradient(90deg, #0891b2, #38bdf8);
          box-shadow: 0 0 12px rgba(56,189,248,.18);
        }
        .vector-count {
          color: #dbeafe;
          font-family: "JetBrains Mono", "Geist Mono", Consolas, monospace;
          text-align: right;
          font-size: .66rem;
        }
        .mono { font-family: "JetBrains Mono", "Geist Mono", Consolas, monospace; }
        @media (max-width: 1100px) {
          .kpi-ribbon { grid-template-columns: repeat(2, minmax(0,1fr)); }
          .ops-grid { grid-template-columns: 1fr; }
        }
        @media (max-width: 700px) {
          .kpi-ribbon { grid-template-columns: 1fr; }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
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
            default=["Low", "Medium", "High"],
        )
        all_sessions = df["session_id"].unique().tolist()
        session_filter = st.sidebar.multiselect(
            "Filter by Session ID",
            options=all_sessions,
            default=all_sessions,
        )
        all_users = (
            df["user_id"].dropna().astype(str).unique().tolist()
            if "user_id" in df.columns
            else []
        )
        user_filter = st.sidebar.multiselect(
            "Filter by reported ID",
            options=all_users,
            default=all_users,
        )
        if len(user_filter) == len(all_users):
            user_filter = None
    else:
        risk_filter = ["Low", "Medium", "High"]
        session_filter = []
        user_filter = []
else:
    time_window = "All time"
    search_query = ""
    risk_filter = None
    session_filter = None
    user_filter = None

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
    user_ids=user_filter,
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

st.markdown(
    '<div class="section-heading"><h3>Session investigation</h3>'
    '<span>Ollama Desktop activity · chronological traces</span></div>',
    unsafe_allow_html=True,
)
st.info(
    "Sessions are grouped by source address and model; people behind a shared address "
    "may be combined. Ollama Desktop does not provide verified person identity. "
    "Recorded user IDs are caller-reported, so per-person blocking is unavailable."
)
session_rows = session_df.copy()
sessions_by_id = {}
selected_session_id = None
selected_session = None
if session_rows.empty:
    st.info("No sessions have been recorded yet.")
else:
    session_rows["activity_status"] = session_rows.apply(
        lambda record: session_activity_status(record.to_dict()), axis=1
    )
    reported_ids = {}
    if not df.empty and "user_id" in df.columns:
        for session_id, group in df.groupby("session_id"):
            values = group["user_id"].dropna().astype(str)
            reported_ids[str(session_id)] = (
                values.iloc[0].strip() if not values.empty else ""
            )
    session_rows["recorded_user_id"] = session_rows["session_id"].map(
        lambda value: reported_ids.get(str(value)) or "Unverified"
    )
    session_summary_columns = [
        "session_id",
        "recorded_user_id",
        "started_at",
        "last_activity_at",
        "activity_status",
        "interaction_count",
        "high_count",
        "medium_count",
    ]
    session_metrics = st.columns(3)
    with session_metrics[0]:
        st.metric("Sessions", len(session_rows))
    with session_metrics[1]:
        st.metric("Open sessions", int(session_rows["ended_at"].isna().sum()))
    with session_metrics[2]:
        high_risk_sessions = int(
            (session_rows["high_count"].fillna(0).astype(int) > 0).sum()
        )
        st.metric("Sessions with high risk", high_risk_sessions)
    st.dataframe(
        session_rows[session_summary_columns].head(8),
        width="stretch",
        hide_index=True,
    )
    sessions_by_id = {
        str(row["session_id"]): row
        for row in session_rows.to_dict("records")
    }
    session_options = list(sessions_by_id)

    def format_session(session_id: str) -> str:
        session = sessions_by_id[session_id]
        return (
            f"{session.get('last_activity_at') or 'Unknown time'} · "
            f"{session.get('interaction_count') or 0} interactions · "
            f"{session.get('high_count') or 0} high risk · {session_id}"
        )

    if st.session_state.get("inspected_session") not in session_options:
        st.session_state["inspected_session"] = session_options[0]
    selected_session_id = st.selectbox(
        "Find a session to inspect",
        options=session_options,
        format_func=format_session,
        key="inspected_session",
    )
    selected_session = sessions_by_id[selected_session_id]

button_label = (
    "Close admin workspace"
    if st.session_state["detailed_view"]
    else "Open admin workspace"
)
header_left, header_right = st.columns([5, 1])
with header_right:
    if st.button(button_label, type="primary", use_container_width=True):
        st.session_state["detailed_view"] = not st.session_state["detailed_view"]
        st.rerun()

latest_record = (
    filtered_df.iloc[0].to_dict()
    if not filtered_df.empty
    else None
)

if latest_record:
    latest_id = latest_record["id"]
    latest_tool_events = load_tool_events(latest_id).to_dict("records")
    latest_model_events = load_model_events(latest_id).to_dict("records")
    guard_classifications = guard_classification_summary(
        latest_model_events,
        guard_model_name=(
            os.environ.get("LLAMA_GUARD_MODEL", "llama-guard3:1b").strip()
            or "llama-guard3:1b"
        ),
    )
    risk_summary = summarize_visible_risk(
        latest_record,
        latest_tool_events,
        guard_classifications,
    )
    risk_level = risk_summary["risk_level"]

    if risk_level == "High":
        status_class = "high"
        status_value = "HIGH RISK"
        status_detail = "Requires operator review"
    elif risk_level == "Medium":
        status_class = "medium"
        status_value = "MEDIUM RISK"
        status_detail = "Review recommended"
    else:
        status_class = "low"
        status_value = "LOW RISK"
        status_detail = "No critical pattern detected"

    timestamp = html.escape(str(latest_record.get("timestamp") or "Unknown time"))
    session_id = html.escape(str(latest_record.get("session_id") or "Unknown session"))
    outcome = html.escape(str(latest_record.get("outcome") or "Unknown"))
    recorded_user_id = _reported_user_id(latest_record)
    user_id = html.escape(recorded_user_id)
    attribution = (
        f"Reported ID {user_id}" if recorded_user_id else "Identity unverified"
    )
    attribution_title = (
        f"Reported caller ID · {user_id}" if recorded_user_id else "Unattributed session"
    )
    user_prompt = html.escape(
        str(latest_record.get("prompt_excerpt") or "No prompt captured")
    )
    output_text = html.escape(
        str(latest_record.get("response_excerpt") or "No model output captured")
    )
    policy_action = html.escape(str(latest_record.get("policy_action") or "warn"))
    input_guard = html.escape(guard_classifications["input"])
    output_guard = html.escape(guard_classifications["output"])

    st.markdown(
        f"""
        <div class="overview-grid">
          <div class="context-card">
            <div class="eyebrow">Latest interaction</div>
            <div class="context-title">{attribution_title}</div>
            <div class="context-meta">{timestamp} · {attribution} · Session {session_id} · Outcome {outcome}</div>
          </div>
          <div class="status-card {status_class}">
            <div class="status-label">Risk classification</div>
            <div class="status-value {status_class}">{status_value}</div>
            <div class="status-detail">{status_detail}</div>
          </div>
        </div>
        <div class="section-heading">
          <h3>Request flow</h3>
          <span>Policy {policy_action}</span>
        </div>
        <div class="flow-panel">
          <div class="flow-grid">
            <div class="flow-node">
              <div class="node-kicker"><span class="node-icon">IN</span> User input</div>
              <div class="node-copy">{user_prompt}</div>
            </div>
            <div class="flow-line"></div>
            <div class="flow-node guardrail">
              <div class="node-kicker"><span class="node-icon">SG</span> ShieldGuard</div>
              <div class="node-copy">Llama Guard input: {input_guard}<br>Rules/session risk: {risk_level}<br>Policy action: {policy_action}<br>Llama Guard output: {output_guard}</div>
            </div>
            <div class="flow-line"></div>
            <div class="flow-node">
              <div class="node-kicker"><span class="node-icon">OUT</span> Model output · Llama Guard {output_guard}</div>
              <div class="node-copy">{output_text}</div>
            </div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="section-heading"><h3>Guardrail findings</h3><span>Plain-language risk explanation</span></div>',
        unsafe_allow_html=True,
    )
    finding_html = '<div class="finding-panel">'
    for surface in risk_summary["surfaces"][:3]:
        finding_detail = html.escape(str(surface["detail"]))
        finding_label = html.escape(str(surface["label"]))
        finding_surface = html.escape(str(surface["surface"]))
        finding_html += (
            '<div class="finding">'
            f'<div class="finding-label">{finding_surface}</div>'
            f'<div class="finding-title"><span class="finding-dot"></span>{finding_label}</div>'
            f'<div class="finding-detail">{finding_detail}</div>'
            '</div>'
        )
    finding_html += "</div>"
    st.markdown(finding_html, unsafe_allow_html=True)
else:
    st.success("LOW RISK — no interactions in the selected view")
    st.info("Run `py main.py` or use the pipeline to generate a request for this view.")

if st.session_state["detailed_view"]:
    st.markdown('<div class="section-heading"><h3>Operations telemetry</h3><span>Live SQLite-backed console</span></div>', unsafe_allow_html=True)
    duration_values = (
        [float(value) for value in filtered_df["duration_ms"].dropna().tolist()]
        if not filtered_df.empty
        else []
    )
    avg_latency = sum(duration_values) / len(duration_values) if duration_values else 0
    session_count = len(visible_sessions)
    kpi_html = (
        '<div class="kpi-ribbon">'
        f'<div class="kpi-card active"><div class="kpi-label">Guardrail latency</div><div class="kpi-value">{avg_latency:.1f} ms</div><div class="kpi-detail">AVG / INTERACTION</div></div>'
        f'<div class="kpi-card"><div class="kpi-label">Interactions in view</div><div class="kpi-value">{total_requests}</div><div class="kpi-detail">SELECTED WINDOW</div></div>'
        f'<div class="kpi-card critical"><div class="kpi-label">Blocked anomalies</div><div class="kpi-value">{blocked_requests}</div><div class="kpi-detail">POLICY OUTCOME</div></div>'
        f'<div class="kpi-card critical"><div class="kpi-label">High-risk events</div><div class="kpi-value">{high_risks}</div><div class="kpi-detail">REVIEW QUEUE</div></div>'
        f'<div class="kpi-card active"><div class="kpi-label">Visible sessions</div><div class="kpi-value">{session_count}</div><div class="kpi-detail">SESSION LIFECYCLE</div></div>'
        '</div>'
    )
    st.markdown(kpi_html, unsafe_allow_html=True)

    command_query = st.text_input(
        "Search console",
        placeholder="Prompt, session, tool, risk, or interaction ID",
        key="console_command_search",
    )
    if command_query:
        filtered_records = filter_interactions(
            filtered_records,
            query=command_query,
        )
        filtered_df = pd.DataFrame(filtered_records, columns=df.columns)

    st.markdown(
        '<div class="section-heading"><h3>Threat timeline</h3><span>Risk events grouped by UTC date</span></div>',
        unsafe_allow_html=True,
    )
    timeline_records = daily_risk_trend(filtered_records)
    if timeline_records:
        timeline_df = pd.DataFrame(timeline_records).set_index("date")
        st.line_chart(timeline_df, height=230)
    else:
        st.info("No interactions are available for the selected time range.")

    triage_df = filtered_df.copy()
    if not triage_df.empty:
        risk_rank = {"High": 3, "Medium": 2, "Low": 1}
        triage_df["_rank"] = triage_df["risk_level"].map(risk_rank).fillna(0)
        triage_df = triage_df.sort_values(
            ["_rank", "timestamp"],
            ascending=[False, False],
        ).drop(columns="_rank")

    prompt_count = int(triage_df["alert_reason"].str.contains("prompt injection", case=False, na=False).sum()) if not triage_df.empty else 0
    tool_count = int(triage_df["tool_name"].notna().sum()) if not triage_df.empty else 0
    output_count = int(triage_df["response_excerpt"].str.contains("secret|credential|confidential|customer information|system prompt", case=False, na=False).sum()) if not triage_df.empty else 0
    vector_data = [
        ("Prompt injection", prompt_count),
        ("Tool abuse", tool_count),
        ("Data leakage", output_count),
        ("Provider failure", failed_requests),
    ]
    vector_max = max([value for _, value in vector_data] or [1])
    vector_html = (
        '<div class="ops-panel">'
        '<div class="ops-panel-header"><div class="ops-panel-title">Threat vectors</div>'
        '<div class="ops-panel-meta">IN-SCOPE SURFACE</div></div>'
        '<div class="vector-list">'
    )
    for name, count in vector_data:
        width = int((count / vector_max) * 100) if vector_max else 0
        vector_html += (
            '<div class="vector-row">'
            f'<div class="vector-name">{html.escape(name)}</div>'
            '<div class="vector-track">'
            f'<div class="vector-bar" style="width:{width}%"></div>'
            '</div>'
            f'<div class="vector-count">{count}</div>'
            '</div>'
        )
    vector_html += "</div></div>"

    triage_html = (
        '<div class="ops-panel">'
        '<div class="ops-panel-header"><div class="ops-panel-title">Triage feed</div>'
        '<div class="ops-panel-meta">SORTED BY RISK</div></div>'
    )
    if triage_df.empty:
        triage_html += '<div class="triage-row"><div class="triage-meta">No matching events</div></div>'
    else:
        for _, row in triage_df.head(8).iterrows():
            risk = str(row.get("risk_level") or "Low").lower()
            risk_label = str(row.get("risk_level") or "Low")
            outcome_label = str(row.get("outcome") or "processing").replace("_", " ")
            title = str(row.get("alert_reason") or "Interaction evaluated")
            owner_id = _reported_user_id(row)
            owner = f"Reported ID {owner_id}" if owner_id else "Identity unverified"
            meta = (
                f"{str(row.get('timestamp') or '')} · {owner} "
                f"· Session {str(row.get('session_id') or '')}"
            )
            triage_html += (
                '<div class="triage-row">'
                f'<div class="risk-pill {risk}">{risk_label[:4].upper()}</div>'
                f'<div class="triage-score">{html.escape(outcome_label[:16])}</div>'
                '<div class="triage-main">'
                f'<div class="triage-title">{html.escape(title[:100])}</div>'
                f'<div class="triage-meta">{html.escape(meta[:180])}</div>'
                '</div>'
                '</div>'
            )
    triage_html += "</div>"

    st.markdown('<div class="ops-grid">' + triage_html + vector_html + '</div>', unsafe_allow_html=True)

    if not triage_df.empty:
        interaction_ids = triage_df["id"].tolist()
        if "inspected_interaction" not in st.session_state:
            st.session_state["inspected_interaction"] = interaction_ids[0]
        if st.session_state["inspected_interaction"] not in interaction_ids:
            st.session_state["inspected_interaction"] = interaction_ids[0]

        interaction_labels = {}
        for row in triage_df.to_dict("records"):
            recorded_id = _reported_user_id(row)
            attribution = (
                f"Reported ID {recorded_id}"
                if recorded_id
                else "Identity unverified"
            )
            interaction_labels[row["id"]] = (
                f"{row.get('risk_level', 'Unknown')} · {attribution} · "
                f"{row.get('timestamp', '')}"
            )
        selected_id = st.selectbox(
            "Inspect interaction",
            options=interaction_ids,
            index=interaction_ids.index(st.session_state["inspected_interaction"]),
            format_func=interaction_labels.get,
            key="inspected_interaction",
        )
        record = triage_df[triage_df["id"] == selected_id].iloc[0]

        st.markdown(
            '<div class="section-heading"><h3>Interaction inspection drawer</h3><span>AI explanation · payload · playbook</span></div>',
            unsafe_allow_html=True,
        )
        explain_tab, payload_tab, playbook_tab = st.tabs(
            ["AI explainability", "Raw JSON payload", "Mitigation playbook"]
        )
        with explain_tab:
            explanation_col, evidence_col = st.columns([1.2, 1])
            with explanation_col:
                st.markdown("**Risk decision**")
                st.info(str(record["alert_reason"]))
                evidence_count = len(
                    [
                        item
                        for item in str(record["alert_reason"]).split(";")
                        if item.strip()
                    ]
                )
                st.progress(min(evidence_count / 4, 1.0))
            with evidence_col:
                st.markdown("**Decision evidence**")
                st.write(f"Risk: `{record['risk_level']}`")
                st.write(f"Policy: `{record['policy_action']}`")
                st.write(f"Outcome: `{record['outcome']}`")
        with payload_tab:
            payload = {
                "interaction_id": record["id"],
                "session_id": record["session_id"],
                "timestamp": record["timestamp"],
                "risk_level": record["risk_level"],
                "policy_action": record["policy_action"],
                "outcome": record["outcome"],
                "prompt_excerpt": record["prompt_excerpt"],
                "response_excerpt": record["response_excerpt"],
                "tool_name": record["tool_name"],
                "tool_arguments": record["tool_arguments"],
            }
            st.code(json.dumps(payload, indent=2, ensure_ascii=False), language="json")
        with playbook_tab:
            st.markdown("**Recommended response**")
            if record["risk_level"] == "High":
                st.error("Block the request or require an operator review.")
            elif record["risk_level"] == "Medium":
                st.warning("Review the tool parameters and allow only the exact allowlist.")
            else:
                st.success("Continue monitoring; no critical policy action is indicated.")
            st.write("1. Validate the prompt and tool arguments.")
            st.write("2. Confirm the configured policy outcome.")
            st.write("3. Review model, guard, and tool telemetry.")
            st.write("4. Export the interaction as audit evidence.")

        model_events = load_model_events(str(selected_id))
        tool_events = load_tool_events(str(selected_id))
        st.markdown(
            '<div class="section-heading"><h3>Execution trace</h3>'
            '<span>Model and guard decisions, plus tool authorization for this interaction</span></div>',
            unsafe_allow_html=True,
        )
        provider_tab, tool_tab = st.tabs(
            ["Model and guard calls", "Tool-call events"]
        )
        with provider_tab:
            if model_events.empty:
                st.info("No model or guard calls were recorded for this interaction.")
            else:
                st.dataframe(model_events, width="stretch", hide_index=True)
        with tool_tab:
            if tool_events.empty:
                st.info("No tool calls were requested for this interaction.")
            else:
                st.dataframe(tool_events, width="stretch", hide_index=True)

    st.markdown(
        '<div class="section-heading"><h3>Operational records</h3><span>Audit tables and exports</span></div>',
        unsafe_allow_html=True,
    )
    trace_tab, audit_tab, policy_tab = st.tabs(
        ["Session trace", "Interaction audit", "Policy history"]
    )
    with trace_tab:
        if selected_session is None or selected_session_id is None:
            st.info("There is no session available to inspect.")
        else:
            session_interactions = get_session_interactions(selected_session_id)
            st.markdown("#### Chronological interaction trace")
            st.caption(
                "Stored prompt and response excerpts are redacted; they are read-only "
                "audit records, not a chat interface."
            )
            if not session_interactions:
                st.info("This session has no recorded interactions.")
            for index, interaction in enumerate(session_interactions):
                risk = str(interaction.get("risk_level") or "Unknown").upper()
                heading = (
                    f"{risk} · {interaction.get('timestamp') or 'Unknown time'} · "
                    f"{str(interaction.get('outcome') or 'unknown').replace('_', ' ')}"
                )
                with st.expander(heading, expanded=index == 0):
                    st.caption(
                        f"Policy: {interaction.get('policy_action') or 'unknown'} · "
                        f"Interaction: {interaction.get('id')}"
                    )
                    st.markdown("**Recorded prompt**")
                    st.write(
                        interaction.get("prompt_excerpt")
                        or "No prompt excerpt recorded."
                    )
                    st.markdown("**Recorded response**")
                    st.write(
                        interaction.get("response_excerpt")
                        or "No response excerpt recorded."
                    )
                    st.write(
                        f"Risk reason: {interaction.get('alert_reason') or 'None recorded'}"
                    )
                    model_events = load_model_events(str(interaction["id"]))
                    tool_events = load_tool_events(str(interaction["id"]))
                    st.markdown("**Guard, model, and tool execution flow**")
                    if model_events.empty:
                        st.info("No model or guard events were recorded.")
                    else:
                        st.dataframe(
                            model_events,
                            width="stretch",
                            hide_index=True,
                        )
                    if tool_events.empty:
                        st.caption("No tool calls were recorded.")
                    else:
                        st.dataframe(
                            tool_events,
                            width="stretch",
                            hide_index=True,
                        )

            if selected_session.get("activity_status") != "Ended":
                with st.expander("Session lifecycle"):
                    confirm_end = st.checkbox(
                        "Confirm ending this session",
                        key=f"confirm_end_{selected_session_id}",
                    )
                    if st.button(
                        "End selected session",
                        disabled=not confirm_end,
                        key=f"end_session_{selected_session_id}",
                    ):
                        try:
                            end_session(selected_session_id)
                            st.success("Session ended.")
                            st.rerun()
                        except (sqlite3.Error, ValueError) as error:
                            st.error(f"Could not end session: {error}")
    with audit_tab:
        if filtered_df.empty:
            st.info("No audit logs match the selected filters.")
        else:
            st.dataframe(filtered_df, width="stretch", hide_index=True)
            st.download_button(
                "Download interactions as CSV",
                data=filtered_df.to_csv(index=False).encode("utf-8"),
                file_name="interaction-audit.csv",
                mime="text/csv",
            )
            st.download_button(
                "Download interactions as JSON",
                data=filtered_df.to_json(
                    orient="records", indent=2, force_ascii=False
                ),
                file_name="interaction-audit.json",
                mime="application/json",
            )
    with policy_tab:
        if policy_history_df.empty:
            st.info("No risk policy changes have been recorded.")
        else:
            st.dataframe(policy_history_df, width="stretch", hide_index=True)

    with st.expander("Database status and backup"):
        st.write(f"**Database:** `{database_status['path']}`")
        st.write(f"**SQLite quick check:** {database_status['integrity']}")
        st.write(f"**File size:** {database_status['size_bytes']:,} bytes")
        st.write(f"**Latest interaction:** {database_status['latest_interaction_at'] or 'None'}")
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
    "Audit excerpts are redacted. Ollama Desktop sessions are traceable, but person-level "
    "attribution and blocking require a trusted identity integration."
)
if os.environ.get("AUTH_MODE", "local").strip().casefold() != "oidc":
    st.warning(
        "Local development mode is for single-machine testing. Configure OIDC and an "
        "administrator role before exposing the SOC to multiple administrators."
    )