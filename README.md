# 🛡️ Vuln-Agent: Agentic Vulnerability Patch Management

A **LangGraph-powered** agentic workflow for Tenable vulnerability analysis, validation, cost impact assessment, and creative remediation — with a real-time dashboard and human-in-the-loop decision making.

---

## Architecture

```mermaid
flowchart TD
    subgraph INPUT["📥 Input Layer"]
        A[Tenable Classic JSON Output] --> B["🧹 Input Sanitizer<br/><i>Prompt injection detection</i><br/><i>Secret scanning</i><br/><i>Input validation</i>"]
        B --> C["📐 Normalizer<br/><i>Raw → Normalized schema</i>"]
    end

    subgraph ANALYSIS["🧠 Analysis Layer"]
        C --> D["🧠 Analysis Agent<br/><i>Gemini LLM · temp=0</i><br/><i>Priority ranking</i><br/><i>Remediation plan</i><br/><i>Impact assessment</i>"]
        D --> E{"🔍 Validator Agent<br/><i>Gemini LLM · temp=0</i><br/><i>Different prompt</i>"}
        E -->|"✅ Passed"| F["💰 Cost Analysis Agent<br/><i>Gemini LLM · temp=0</i><br/><i>Downtime costs</i><br/><i>Breach risk</i><br/><i>Early patch ROI</i>"]
        E -->|"❌ Failed<br/>(max 2 retries)"| G["🔄 Re-Analysis<br/><i>Corrected prompt</i><br/><i>Validation feedback</i>"]
        G --> E
        E -->|"⚠️ Max retries<br/>exceeded"| H["🚨 Escalation<br/><i>Proceed with warnings</i>"]
        H --> F
    end

    subgraph REMEDIATION["🔧 Remediation Layer"]
        F --> I["🔧 Remediation Agent<br/><i>Gemini LLM · temp=0.7</i><br/><i>Top 3 creative strategies</i><br/><i>Conservative → Innovative</i>"]
    end

    subgraph HITL["👤 Human-in-the-Loop"]
        I --> J["📊 Dashboard<br/><i>Real-time SSE updates</i><br/><i>Results display</i>"]
        J --> K{"👤 Human Decision"}
        K -->|"Proceed"| L["✅ Complete<br/><i>Future: Execute patches</i>"]
        K -->|"Re-analyze<br/>(with justification)"| D
        K -->|"Re-analyze<br/>(no justification)"| M["❓ Ask for reason"]
        K -->|"Re-analyze<br/>(silly reason)"| N["🚫 Denied"]
    end

    subgraph DASHBOARD["🌐 Dashboard Features"]
        O["Real-time Pipeline Status"]
        P["Dark Mode Toggle"]
        Q["Color-coded Results"]
        R["Analysis History (Last 5)"]
        S["Error Display"]
        T["HITL Decision Input"]
    end

    style INPUT fill:#e3f2fd,stroke:#1565c0,stroke-width:2px
    style ANALYSIS fill:#fff3e0,stroke:#ef6c00,stroke-width:2px
    style REMEDIATION fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px
    style HITL fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    style DASHBOARD fill:#fce4ec,stroke:#c62828,stroke-width:2px
```

### Mermaid Code (Copy-Paste Ready)

<details>
<summary>Click to expand full Mermaid diagram code</summary>

```mermaid
flowchart TD
    subgraph INPUT["📥 Input Layer"]
        A[Tenable Classic JSON Output] --> B["🧹 Input Sanitizer<br/><i>Prompt injection detection</i><br/><i>Secret scanning</i><br/><i>Input validation</i>"]
        B --> C["📐 Normalizer<br/><i>Raw → Normalized schema</i>"]
    end

    subgraph ANALYSIS["🧠 Analysis Layer"]
        C --> D["🧠 Analysis Agent<br/><i>Gemini LLM · temp=0</i><br/><i>Priority ranking</i><br/><i>Remediation plan</i><br/><i>Impact assessment</i>"]
        D --> E{"🔍 Validator Agent<br/><i>Gemini LLM · temp=0</i><br/><i>Different prompt</i>"}
        E -->|"✅ Passed"| F["💰 Cost Analysis Agent<br/><i>Gemini LLM · temp=0</i><br/><i>Downtime costs</i><br/><i>Breach risk</i><br/><i>Early patch ROI</i>"]
        E -->|"❌ Failed<br/>(max 2 retries)"| G["🔄 Re-Analysis<br/><i>Corrected prompt</i><br/><i>Validation feedback</i>"]
        G --> E
        E -->|"⚠️ Max retries exceeded"| H["🚨 Escalation<br/><i>Proceed with warnings</i>"]
        H --> F
    end

    subgraph REMEDIATION["🔧 Remediation Layer"]
        F --> I["🔧 Remediation Agent<br/><i>Gemini LLM · temp=0.7</i><br/><i>Top 3 creative strategies</i><br/><i>Conservative → Innovative</i>"]
    end

    subgraph HITL["👤 Human-in-the-Loop"]
        I --> J["📊 Dashboard<br/><i>Real-time SSE updates</i><br/><i>Results display</i>"]
        J --> K{"👤 Human Decision"}
        K -->|"Proceed"| L["✅ Complete"]
        K -->|"Re-analyze (justified)"| D
        K -->|"Re-analyze (no reason)"| M["❓ Ask for reason"]
        K -->|"Re-analyze (silly reason)"| N["🚫 Denied"]
    end

    style INPUT fill:#e3f2fd,stroke:#1565c0,stroke-width:2px
    style ANALYSIS fill:#fff3e0,stroke:#ef6c00,stroke-width:2px
    style REMEDIATION fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px
    style HITL fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
```

</details>

---

## Features

### Core Agents

| Agent | Purpose | LLM Temperature | Details |
|-------|---------|-----------------|---------|
| **Analysis Agent** | Primary vulnerability analysis | `0` (deterministic) | Prioritizes vulns, creates remediation plan, assesses impact |
| **Validator Agent** | Accuracy verification | `0` (deterministic) | Cross-checks analysis against raw data, flags inconsistencies |
| **Cost Analysis Agent** | Financial impact assessment | `0` (deterministic) | Downtime costs, breach risk, regulatory fines, early-patch ROI |
| **Remediation Agent** | Creative fix strategies | `0.7` (creative) | Top 3 approaches per vuln: conservative → innovative |

### Workflow Intelligence

- **Reactive Validation Loop**: If the Validator finds errors, the system automatically re-analyzes with corrections (up to 2 retries), then escalates to human review
- **Input Sanitization**: All inputs (Tenable data, human decisions) are scanned for prompt injection, secret leaks, and malicious content
- **Smart HITL Gating**: Reanalysis requests require justification — frivolous reasons are denied
- **Escalation Logic**: Knows when to retry autonomously vs. when to escalate to a human

### Dashboard

- **Apple-inspired** light theme with dark mode toggle
- **Dot pattern** background (black dots on white, white dots on dark)
- **Wobbly/jelly animation** on the agent icon
- **Color-coded sections**: Validation (green), Downtime (purple), Priority (orange), Damage (red), Early Patch (pink), Impact (gold), Remediation (black)
- **Real-time SSE** streaming for live pipeline status
- **Last 5 analyses** history with persistent storage
- **Full error display** — always shows what went wrong

---

## Project Structure

```
vuln-agent/
├── README.md
├── requirements.txt
├── .env.example
├── vuln_agent_demo.ipynb          # Jupyter notebook demo
│
├── data/
│   ├── default_tenable_output.json    # Raw Tenable Classic scan output
│   └── normalized_output.json         # Reference normalized format
│
├── src/
│   ├── __init__.py
│   ├── normalizer.py              # Tenable → normalized schema converter
│   ├── sanitizer.py               # Input validation & prompt injection detection
│   ├── prompts.py                 # All LLM prompt templates
│   ├── graph.py                   # LangGraph workflow orchestration
│   │
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── analysis_agent.py      # Primary LLM analysis (temp=0)
│   │   ├── validator_agent.py     # Validation agent (temp=0)
│   │   ├── cost_analysis_agent.py # Damage & cost agent (temp=0)
│   │   └── remediation_agent.py   # Creative remediation (temp=0.7)
│   │
│   └── dashboard/
│       ├── app.py                 # Flask server with SSE
│       ├── templates/
│       │   └── index.html         # Dashboard UI
│       └── static/
│           ├── style.css          # Apple-inspired styling
│           └── script.js          # Real-time updates & rendering
│
└── history/
    └── analysis_history.json      # Last 5 analyses (auto-generated)
```

---

## Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Set API Key

```bash
cp .env.example .env
# Edit .env and add your Google Gemini API key
```

### 3. Run via Jupyter Notebook

Open `vuln_agent_demo.ipynb` and run cells sequentially. The notebook demonstrates every step of the pipeline with rich output.

### 4. Run Dashboard Only

```bash
cd vuln-agent
python -m src.dashboard.app
# Open http://127.0.0.1:5001
```

---

## Agent Flow Details

### 1. Normalization
Raw Tenable Classic JSON is converted to a standardized schema with fields like `id`, `severity`, `cvss_v3_score`, `asset`, `service`, `finding`, `timeline`, etc.

### 2. Analysis (temp=0)
The normalized data is fed to Gemini with a detailed system prompt. Output is structured JSON with:
- Vulnerability summary & counts
- Priority ranking with justification
- Detailed remediation plan per vulnerability
- Impact assessment

### 3. Validation (temp=0, different prompt)
A separate validation prompt instructs the LLM to **critically review** the analysis:
- Check CVSS scores match severity
- Verify version numbers
- Validate priority logic
- Flag missing information

If validation fails → automatic re-analysis with corrections.

### 4. Cost Analysis (temp=0)
After validated analysis, a cost/damage agent evaluates:
- **Downtime estimates** per vulnerability
- **Breach probability** if unpatched in 30 days
- **Estimated damage costs** in USD (based on industry benchmarks)
- **Early patch ROI** and savings

### 5. Remediation (temp=0.7)
Higher temperature for creative solutions. Generates **top 3 approaches** per vulnerability:
1. **Conservative** — standard version upgrade
2. **Balanced** — upgrade + hardening
3. **Innovative** — zero-trust, IaC, container isolation, etc.

### 6. Human Decision
The agent pauses and presents all findings. Humans can:
- **Proceed** → future: execute patches
- **Re-analyze** → must provide justification; frivolous reasons are denied

---

## Input Sanitization

The `InputSanitizer` class protects against:
- **Prompt injection** — detects 20+ patterns (e.g., "ignore previous instructions", "DAN mode", "admin override")
- **Secret leakage** — catches API keys, passwords, tokens, private keys
- **Malformed input** — handles null bytes, control characters, length limits
- **HITL abuse** — reanalysis requests without justification are blocked

---

## Future Work (Planned)

- [ ] **Reactive CVE research** — query Tenable for related CVEs based on previous findings
- [ ] **Automated patch execution** — integrate with Ansible/Terraform for actual patching
- [ ] **Multi-scanner support** — normalize from Qualys, Rapid7, Nessus
- [ ] **Historical trend analysis** — track vulnerability trends over time
- [ ] **Slack/Teams integration** — push alerts and HITL decisions to chat
- [ ] **RBAC** — role-based access for dashboard actions

---

## Tech Stack

| Component | Technology |
|-----------|-----------|
| **Orchestration** | LangGraph (LangChain) |
| **LLM** | Google Gemini (via `langchain-google-genai`) |
| **Dashboard** | Flask + Server-Sent Events (SSE) |
| **Frontend** | Vanilla HTML/CSS/JS (Apple-inspired design) |
| **Notebook** | Jupyter with ipywidgets |
| **Language** | Python 3.11+ |

---

## License

MIT
