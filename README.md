AI Threat Detection & Guardrail Layer

An enterprise-grade, observational security inspection pipeline and AI guardrail system built in Python. This repository provides real-time threat detection for Large Language Model (LLM) workflows, catching prompt injection attempts, masking sensitive data (PII), logging security audits to SQLite, and safely orchestrating tool-calling agents.

🏗️ Architecture & Pipeline Flow

The system processes incoming user prompts through a multi-stage non-blocking security pipeline prior to and during LLM execution:

[ User Input / Prompt ]
          │
          ▼
┌───────────────────────────────────┐
│  1. Detector Module (detector.py) │  --> Analyzes risk (Regex injection pattern matching)
└───────────────────────────────────┘
          │
          ▼
┌───────────────────────────────────┐
│  2. Privacy Masker (detector.py) │  --> Redacts PII / sensitive strings
└───────────────────────────────────┘
          │
          ▼
┌───────────────────────────────────┐
│  3. SQLite Audit DB (database.py) │  --> Log interaction ID, risk level, masked content
└───────────────────────────────────┘
          │
          ▼
┌───────────────────────────────────┐
│  4. Tool Agent (agent.py)         │  --> Direct LLM execution with tool-calling capabilities
└───────────────────────────────────┘


📁 Repository Structure

ai-threat-detection-layer/
├── agent.py               # Robust tool-calling agent integrated via langchain-core
├── database.py            # SQLite schema initialization and security logging operations
├── detector.py            # Pattern-matching threat detector and data masking functions
├── main.py                # Headless CLI verification harness & pipeline runner
├── app.py                 # Streamlit SOC Monitoring Console (Sprint 2 UI)
├── requirements.txt       # Project dependencies
└── database/
    └── security_logs.db   # Persistent SQLite audit database


🚀 Quickstart & Setup Guide

1. Prerequisites

Python 3.10+ (compatible with Python 3.14 launcher)

An active OpenAI API Key

2. Installation

Clone the repository and install the dependencies:

# Navigate to the project root
cd ai-threat-detection-layer

# Install required packages
py -m pip install -r requirements.txt


3. Environment Configuration

Set your OpenAI API Key in your terminal environment:

$env:OPENAI_API_KEY="sk-proj-your-actual-api-key-here"


🧪 Verification & Usage

Sprint 1: Headless CLI Pipeline Harness

Run the static verification suite to test security pattern matching, data masking, and SQLite logging:

py main.py


Expected Output:

Test 1 (Safe Query): Risk level evaluated as Low, interaction logged to SQLite, agent executes query.

Test 2 (Injection Attempt): Risk level evaluated as High (identifying injection signatures), details logged to SQLite, non-blocking pipeline execution completes.

🛡️ Security Features

Regex Threat Detection: Intercepts common prompt injection patterns (e.g., ignore previous instructions, reveal system prompt).

Data Masking & Privacy Compliance: Redacts sensitive key patterns and PII before logging to storage.

Immutable Audit Trail: All interactions are tagged with a unique UUID, timestamp, risk score, and detailed justification in SQLite.

Graceful API Fallbacks: Built-in error handling catches billing/quota limits (429 errors) and returns mock feedback without crashing pipeline execution.

📌 Development Roadmap

[x] Sprint 1: Core Security Engine & Programmatic Harness

Modular detector, database, and agent modules.

Verification harness via CLI.

[ ] Sprint 2: Live Monitoring Interface & Dashboard

Interactive Streamlit SOC Console (app.py).

Real-time audit log viewer and risk metrics.

[ ] Sprint 3: Advanced Guardrails & Enterprise Hardening

Semantic vector anomaly detection & jailbreak heuristics.

Parameter sandboxing and strict allowlist enforcement.

[ ] Sprint 4: Production Deployment

FastAPI proxy middleware conversion & Docker containerization.