# Autonomous Security Auditing & Auto-Remediation Bot

Sistem otomatisasi keamanan berbasis AI Agent untuk memindai (SCA & SAST), menganalisis jangkauan kerentanan (*reachability triage*), memperbaiki kode secara deterministik (*auto-remediation*), menguji di sandbox ephemeral Docker terisolasi (`--network none`), dan membuka Pull Request setelah mendapatkan persetujuan (*Human-in-the-Loop*).

---

## 🏗️ Arsitektur Sistem

```text
               +-------------------------------------------+
               |  Cron / Scheduled Trigger / Repo Webhook  |
               +-------------------------------------------+
                                     │
                                     ▼
                      +-----------------------------+
                      |   n8n Workflow Engine       |
                      |   (Queue Mode via Redis)    |
                      +-----------------------------+
                                     │ (HTTP Task Dispatch)
                                     ▼
                      +-----------------------------+
                      |   Security Agent Core       |
                      |   (FastAPI + LangGraph)     |
                      +-----------------------------+
                         │           │           │
         ┌───────────────┘           │           └───────────────┐
         ▼                           ▼                           ▼
+-----------------+         +-----------------+         +-----------------+
|   Trivy CLI     |         |   Semgrep CLI   |         | LiteLLM Gateway |
|   (SCA Scanner) |         |  (SAST Scanner) |         +-----------------+
+-----------------+         +-----------------+                  │
         │                           │             ┌─────────────┴─────────────┐
         └───────────────┬───────────┘             ▼                           ▼
                         ▼                  +-------------+             +-------------+
             +-----------------------+      | Claude/GPT  |             | Local Ollama|
             | Triage & Reachability |      | (Reasoning) |             | (Fallback)  |
             +-----------------------+      +-------------+             +-------------+
                         │
                         ▼
             +-----------------------+
             | Code Patch Generator  |
             +-----------------------+
                         │
                         ▼
             +-----------------------+
             |  Ephemeral Sandbox    | ◄── (Network: NONE, Memory Limit: 1GB)
             |  (Docker Runner)      |
             +-----------------------+
                    │         │
      (Tests Pass)  │         │ (Tests Fail)
                    │         └──► [Self-Correction Loop: Max 3x]
                    ▼
             +-----------------------+
             | Human-in-the-Loop Gate| ◄── n8n Telegram / Slack Webhook
             +-----------------------+
                    │ (Approved)
                    ▼
             +-----------------------+
             | GitHub API / Open PR  |
             +-----------------------+
```

---

## 📁 Struktur Direktori

```text
.
├── .env.example                          # Template konfigurasi environment
├── docker-compose.yml                    # Traefik, n8n, Agent Core, LiteLLM, Postgres, Redis
├── litellm-config.yaml                   # Model routing, token budgeting ($5/hari), dan fallback
├── dokumen_rencana_arsitektur_implementasi.md  # Dokumen spesifikasi arsitektur
├── agent-core/                           # Backend Python Agent Core
│   ├── Dockerfile                        # Image berbasis Python 3.11 + Git + Docker CLI + Trivy + Semgrep
│   ├── requirements.txt                  # Dependensi Python
│   └── src/
│       ├── api/                          # FastAPI endpoints (Dispatch & Health)
│       ├── config.py                     # Pydantic Settings
│       ├── db/                           # PostgreSQL repository & audit tracking
│       ├── graph/                        # LangGraph State Machine (7 nodes)
│       ├── llm/                          # LiteLLM Proxy Client (Triage & Deep Patching)
│       ├── sandbox/                      # Runner container terisolasi (--network none)
│       ├── scanners/                     # Parser & Runner Trivy SCA & Semgrep SAST
│       ├── schemas/                      # Pydantic State & VulnerabilityItem
│       ├── triage/                       # Reachability Analyzer (AST / Import check)
│       └── vcs/                          # GitHub REST API client & PR formatter
├── n8n/
│   └── workflows/
│       └── security_audit_pipeline.json  # Workflow n8n impor siap pakai (Cron & Telegram HITL)
└── tests/                                # Unit test suite komprehensif (17 passed)
```

---

## 🚀 Panduan Menjalankan

### 1. Salin Konfigurasi Environment
```bash
cp .env.example .env
```
Sesuaikan API key (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, atau `GEMINI_API_KEY`), GitHub Token (`GITHUB_TOKEN`), dan kredensial database.

### 2. Jalankan Seluruh Stack via Docker Compose
```bash
docker compose up -d --build
```

Layanan yang akan aktif:
- **Traefik Ingress**: `http://localhost:80` / `https://localhost:443`
- **n8n Orchestrator**: `http://localhost:5678`
- **LiteLLM Gateway**: `http://localhost:4000`
- **Security Agent Core**: `http://localhost:8000`
- **PostgreSQL 16**: Port `5432`
- **Redis 7**: Port `6379`

### 3. Menjalankan Unit Test Lokal
```bash
uv run --with pytest --with pytest-asyncio --with langgraph pytest tests/
```
Output:
```text
======================= 17 passed in 0.40s =======================
```

