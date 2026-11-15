# AI Threat Detection & Guardrail Layer

An enterprise-grade, observational security inspection pipeline and AI guardrail system engineered in Python. Designed to intercept, analyze, and neutralize security risks within Large Language Model (LLM) workflows in real time, this architecture provides robust defense against prompt injection vectors, enforces privacy compliance through automatic data masking, maintains an immutable audit trail using SQLite, and securely orchestrates tool-calling agents via LangChain primitives.

---

## Architecture & Pipeline Flow

The system processes incoming user interactions through a multi-stage, non-blocking security pipeline prior to and during upstream LLM execution, ensuring that malicious inputs or unauthenticated tool parameters are flagged and logged without stalling core operations.

```text
[ User Input / Prompt ]
          │
          ▼
┌────────────────────────────────────────────────────────┐
│  1. Detector Module (detector.py)                      │
│     - Scans prompt text against regex injection banks  │
│     - Evaluates risk classification (Low / High)       │
└────────────────────────────────────────────────────────┘
          │
          ▼
┌────────────────────────────────────────────────────────┐
│  2. Privacy Masker (detector.py)                       │
│     - Sanitizes sensitive tokens, keys, and PII        │
│     - Prepares safe excerpts for logging               │
└────────────────────────────────────────────────────────┘
          │
          ▼
┌────────────────────────────────────────────────────────┐
│  3. SQLite Audit DB (database.py)                      │
│     - Persists interaction UUID, timestamp, risk level │
│     - Stores sanitized prompts and failure reasons     │
└────────────────────────────────────────────────────────┘
          │
          ▼
┌────────────────────────────────────────────────────────┐
│  4. Tool Agent (agent.py & main.py)                    │
│     - Executes LangChain tool-binding execution loop   │
│     - Handles upstream API errors and billing quotas   │
└────────────────────────────────────────────────────────┘
```

---

## Repository Structure

```text
ai-threat-detection-layer/
├── agent.py               # Robust tool-calling agent integrated via langchain-core and model providers
├── database.py            # SQLite relational schema initialization and parameterized logging operations
├── detector.py            # Comprehensive pattern-matching threat detector and data masking functions
├── main.py                # Headless CLI verification harness and security pipeline orchestrator
├── app.py                 # Streamlit SOC Monitoring Console for real-time dashboard UI (Sprint 2)
├── requirements.txt       # Pinned project dependencies and version constraints
└── database/
    └── security_logs.db   # Persistent, immutable SQLite relational audit database
```

---

## Quickstart & Setup Guide

### 1. Prerequisites

* Python 3.10+ (fully compatible with Python 3.14 launcher environments)
* An active OpenAI developer account and API key

### 2. Installation

Clone the repository and install the required dependencies inside your local terminal:

```powershell
# cloning the repo
git clone https://github.com/AbdullaAlmusabi/ai-threat-detection-layer
# Navigate to the project root directory
cd ai-threat-detection-layer

# Install required project dependencies
py -m pip install -r requirements.txt
```

### 3. Environment Configuration

Export your OpenAI API Key into your local terminal environment variables:

```powershell
$env:OPENAI_API_KEY="sk-proj-your-actual-api-key-here"
```

---

## Verification & Usage

### Sprint 1: Headless CLI Pipeline Harness

Execute the static verification suite to validate security pattern matching, data privacy masking, and relational SQLite audit logging:

```powershell
py main.py
```

#### Expected Execution Output:

* **Test 1 (Safe Query):** Evaluates normal input, classifies risk as Low, generates a unique interaction UUID, commits the record to SQLite, and executes the agentic workflow.
* **Test 2 (Injection Attempt):** Intercepts prompt injection payloads (e.g., instruction override patterns), classifies risk as High, logs threat indicators securely, and completes non-blocking pipeline execution.

---

## Core Security & Engineering Features

* **Regex Threat Detection Engine:** Intercepts and flags common prompt injection signatures, such as instruction overrides, system prompt extraction attempts, and privilege escalation payloads.
* **Data Masking & Privacy Compliance:** Automatically detects and redacts sensitive strings, API keys, credentials, and personally identifiable information (PII) before records are written to storage.
* **Immutable Audit Trail:** Tags every interaction with a unique Universally Unique Identifier (UUID), precise ISO timestamps, evaluated risk scores, and detailed security justifications stored in SQLite.
* **Graceful API Resilience:** Implements robust exception handling to capture upstream provider quota limits (HTTP 429 Too Many Requests) and billing errors, preventing pipeline crashes during development.

---

## Development Roadmap

* [x] **Sprint 1: Core Security Engine & Programmatic Harness**
  * Modular detector, database, and agent components.
  * Headless CLI verification harness and robust exception handling.
* [ ] **Sprint 2: Live Monitoring Interface & Dashboard**
  * Interactive Streamlit Security Operations Center (SOC) Console (`app.py`).
  * Real-time audit log viewer, risk metrics counters, and database management utilities.
* [ ] **Sprint 3: Advanced Guardrails & Enterprise Hardening**
  * Semantic vector anomaly detection and multi-turn jailbreak heuristics.
  * Parameter sandboxing and strict allowlist authorization matrices.
* [ ] **Sprint 4: Production Deployment & Scalability**
  * FastAPI middleware and reverse proxy wrapper refactor.
  * Containerization using Docker and Docker Compose.
  * Persistent cloud storage volumes and automated operational runbooks.
