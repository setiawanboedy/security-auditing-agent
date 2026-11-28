# Autonomous Security Auditing & Auto-Remediation Bot

[![Continuous Integration](https://github.com/setiawanboedy/security-auditing-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/setiawanboedy/security-auditing-agent/actions/workflows/ci.yml)

Sistem otomatisasi keamanan *end-to-end* berbasis AI Agent untuk memindai kerentanan repositori (**Trivy SCA + Semgrep SAST**), menyaring *false positive* lewat **Reachability Triage**, membuat patch minimal secara deterministik (**LangGraph + LiteLLM/AGY**), menguji patch di **Two-Stage Isolated Docker Sandbox** (`--network none` + `--cap-drop=ALL`), dan mengirimkan **Bundled Pull Request** dengan gerbang persetujuan manusia (**Human-in-the-Loop** via Telegram, Web Dashboard, atau GitHub).

---

## Masalah yang Diselesaikan

1. **Alert Fatigue pada Scanner Tradisional**: Scanner dependensi sering membanjiri tim dengan puluhan CVE dari *transitive dependencies* yang sebenarnya tidak pernah dipanggil di kode aplikasi (`ReachabilityAnalyzer` menyaring *dead code* secara statis sebelum memanggil LLM).
2. **Patch AI yang Merusak Build / Test**: Perubahan kode atau versi paket diuji langsung di sandbox ephemeral dua tahap (Stage 1 install dengan `--ignore-scripts` di volume staging terisolasi, Stage 2 verifikasi test/build offline dengan `--network none`), lengkap dengan *self-correction loop* hingga 3x berdasarkan `stderr` asli.
3. **Spam Pull Request & Konflik Git**: Banyak temuan dalam file manifest yang sama digabungkan menjadi satu branch dan satu **Bundled PR** terstruktur (maksimal `10` item per batch), lalu dikendalikan oleh developer lewat tombol inline Telegram atau Dashboard.

---

## Arsitektur Sistem

```mermaid
flowchart LR
    Trigger["Dashboard / Scheduler / Telegram /scan"] --> Core["Security Agent Core (FastAPI + LangGraph)"]
    n8n["n8n Queue Mode (Redis)"] <-->|"Webhook & Scheduled Dispatch"| Core

    subgraph Pipeline["LangGraph 7-Node State Machine"]
        N1["1. clone_and_scan (Trivy + Semgrep)"] --> N2["2. reachability_triage (Regex + AST + LLM)"]
        N2 --> N3["3. patch_generation (Bundled Manifest + Code)"]
        N3 --> N4["4. sandbox_verification (Two-Stage DooD)"]
        N4 -->|"Gagal + retry tersisa"| N5["5. reflection_and_retry"]
        N5 --> N3
        N4 -->|"Pass"| N6["6. human_approval"]
        N6 --> N7["7. pr_delivery (GitHub PR + Telegram)"]
    end

    Core --> Pipeline
    Core -->|"LLM Routing + Budget"| LiteLLM["LiteLLM Proxy (Cloud / Ollama Fallback)"]
    Core -->|"Audit Trail & State"| PG["PostgreSQL + JSONB"]
    N4 -->|"Isolated Volume secbot_sandbox_staging"| Sandbox["Ephemeral Sibling Container (--network none)"]
```

---

## Tampilan Control Panel & Pipeline Live Logs

### 1. Control Panel & Scheduled Multi-Repo Management
Menghubungkan GitHub (OAuth / PAT), memantau status engine AI, dan memilih repositori mana saja yang ikut pemindaian terjadwal otomatis.

![Dashboard & Scheduled Multi-Repo](docs/assets/dashboard-multirepo.png)

### 2. Real-Time Pipeline Stepper & Live Console Logs
Inspeksi log eksekusi per tahap ala GitHub Actions (`Trivy + Semgrep` -> `Reachability Triage` -> `Patch Engineering` -> `Ephemeral Sandbox` -> `PR Delivery`).

![Pipeline Live Logs](docs/assets/pipeline-live-logs.png)

### 3. Verifikasi Sandbox Lolos & Bundled PR Terbentuk
Setelah patch lolos verifikasi di sandbox terisolasi, PR siap ditinjau langsung di GitHub atau di-approve/merge dari Telegram.

![Pull Request Verified](docs/assets/pipeline-pr-verified.png)

---

## Keunggulan Keamanan & Engineering

- **Isolated DooD Sandbox (`secbot_sandbox_staging`)**: Container sandbox sibling hanya me-mount named volume staging terpisah (bukan `--volumes-from security-agent-core`), sehingga file sensitif seperti `.env`, session OAuth, dan `/var/run/docker.sock` tidak pernah terekspos ke kode repo target.
- **Container Hardening & Two-Stage Isolation**:
  - Stage 1 (`bridge`): Mengunduh dependensi di direktori staging terpisah dengan `--ignore-scripts` (npm) / `--no-scripts --no-plugins` (Composer).
  - Stage 2 (`none`): Menjalankan unit test, build fallback, atau syntax check tanpa akses internet, dengan `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--memory`, `--cpus`, dan `--pids-limit`.
- **Dual-Mode Approval & Reliable Telegram Notifier**: Mendukung auto-PR + inline button `[APPROVE & MERGE]` / `[CLOSE PR]` di Telegram maupun pre-PR approval, dilengkapi `httpx.AsyncClient` terpisah dengan retry exponential backoff.
- **Proteksi Control Panel & Web Terminal**: Set `DASHBOARD_AUTH_TOKEN` di `.env` untuk mengunci Dashboard, API, dan WebSocket PTY (`/ws/terminal`) dengan validasi *constant-time*, atau set `ENABLE_WEB_TERMINAL=false` untuk menonaktifkan endpoint Web Terminal sepenuhnya.
- **Single-File Production Deploy**: [`deploy.sh`](deploy.sh) mengotomasi preflight VPS, pembuatan secret `.env` (`chmod 600`), pengikatan port internal ke `127.0.0.1` agar tidak menembus UFW, Traefik TLS, dan backup PostgreSQL (`pg_dump`).

---

## Struktur Direktori

```text
.
├── .github/workflows/
│   ├── ci.yml                      # CI: Ruff static checks, unified Pytest, Compose config
│   └── docker-build.yml            # Build & push image security-auditing-agent-core ke GHCR
├── agent-core/
│   ├── Dockerfile                  # Python 3.11 + Git + Docker CLI + Trivy + Semgrep
│   ├── requirements.txt            # Dependensi FastAPI, LangGraph, asyncpg, httpx, dll.
│   └── src/
│       ├── api/                    # FastAPI routes, Auth Guard, Dashboard, Web Terminal, TelegramBot
│       ├── db/                     # PostgreSQL schema & repository (runs, vulns, auth, schedules)
│       ├── graph/                  # LangGraph 7-node workflow & StepLogger
│       ├── llm/                    # LiteLLM Proxy Client & Antigravity CLI Client
│       ├── sandbox/                # DockerSandboxRunner (Two-Stage + isolated staging volume)
│       ├── scanners/               # Runner & parser Trivy SCA & Semgrep SAST
│       ├── schemas/                # Pydantic SecurityAgentState & VulnerabilityItem
│       ├── templates/              # UI Dashboard & Web Terminal (xterm.js)
│       ├── triage/                 # ReachabilityAnalyzer (Manifest + Regex/AST + LLM)
│       └── vcs/                    # GitHub REST API client & Bundled PR formatter
├── docs/
│   ├── assets/                     # Screenshot UI untuk dokumentasi
│   ├── study-guide/                # Panduan belajar arsitektur lengkap & bank Q&A interview
│   ├── dokumen_rencana_arsitektur_implementasi.md
│   └── PANDUAN_LANGKAH_PENGUJIAN.md
├── n8n/workflows/                  # Workflow n8n siap impor (Cron & HITL webhook)
├── scripts/                        # Utilitas lokal & live integration checks
├── tests/                          # Unified Pytest unit test suite
├── deploy-prod.sh                  # Script deploy & update produksi (pull GHCR + Cloudflare Tunnel)
├── deploy.sh                       # Script deploy & maintenance (mendukung mode Traefik & --prod)
├── docker-compose.prod.yml         # Stack produksi tanpa Traefik (GHCR image + network universal)
├── docker-compose.yml              # Stack lokal/Traefik (build dari source)
└── litellm-config.yaml             # Routing triage-model, patch-model, budget & Ollama fallback
```

---

## Cara Menjalankan

### 1. Konfigurasi Environment
```bash
cp .env.example .env
```
Sesuaikan kredensial (`GITHUB_TOKEN` atau GitHub OAuth App, `LLM_PROVIDER`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, dan `DASHBOARD_AUTH_TOKEN` untuk deployment publik).

### 2. Jalankan Stack via Docker Compose (Lokal)
```bash
docker compose up -d --build
```
Akses layanan utama:
- **Security Bot Control Panel**: `http://localhost:8000`
- **Web Terminal**: `http://localhost:8000/terminal`
- **n8n Orchestrator**: `http://localhost:5678`
- **LiteLLM Proxy**: `http://localhost:4000`

### 3. Deploy ke VPS Produksi (GHCR + Cloudflare Tunnel — Disarankan)
Image `security-agent-core` dibuild otomatis oleh GitHub Actions (`.github/workflows/docker-build.yml`) saat push ke branch `master`/`main` (atau trigger manual `workflow_dispatch`) dan dipublish ke `ghcr.io/setiawanboedy/security-auditing-agent-core:latest`.

1. Pastikan package `security-auditing-agent-core` di GitHub Packages bersifat **Public**, atau isi `GHCR_USERNAME` & `GHCR_TOKEN` (`read:packages`) di `.env` VPS.
2. Siapkan `.env` (atau biarkan `./deploy-prod.sh` membuatnya otomatis dari `.env.example` dengan secret ter-generate), lalu isi `CLOUDFLARE_TUNNEL_TOKEN` (jika container `cloudflared-tunnel` belum berjalan di VPS), `AGENT_CORE_HOST`, serta kredensial GitHub/Telegram/LLM.
3. Jalankan deployment otomatis (membuat network `universal`, menyalakan `cloudflared-tunnel`, pull image GHCR via `docker-compose.prod.yml`, dan verifikasi health):
```bash
chmod +x deploy-prod.sh
./deploy-prod.sh
```
Di dashboard Cloudflare Zero Trust Tunnel, arahkan hostname publik Anda ke service `http://security-agent-core:8000`. Untuk VPS spek kecil (1 vCPU / 2 GB RAM), `n8n` dan `litellm` dibuat opsional secara default (`litellm` otomatis aktif jika `LLM_PROVIDER=litellm`, dan `n8n` bisa diaktifkan via `ENABLE_N8N=true` atau `./deploy-prod.sh --with-n8n`) serta setiap service dibatasi resource-nya agar tidak memicu OOM/CPU 100%.

Alternatif jika ingin deploy dengan **Traefik (port 80/443 + Let's Encrypt TLS)** dan build lokal dari source via `docker-compose.yml`:
```bash
chmod +x deploy.sh
./deploy.sh deploy --domain secbot.example.com --email admin@example.com
```
Perintah manajemen lain: `./deploy.sh update [--prod]`, `./deploy.sh status [--prod]`, `./deploy.sh logs [service]`, `./deploy.sh backup [--prod]`.

### 4. Menjalankan Linter & Unit Test Suite
```bash
uv run --with-requirements agent-core/requirements.txt --with pytest --with pytest-asyncio --with ruff ruff check --select E9,F63,F7,F82 agent-core/src tests
uv run --with-requirements agent-core/requirements.txt --with pytest --with pytest-asyncio pytest tests/ -v
```

---

## Dokumentasi & Study Guide

Untuk penjelasan mendalam mulai dari tingkat pemula sampai bedah arsitektur dan persiapan *technical interview*, buka seri dokumentasi di [`docs/study-guide/`](docs/study-guide/README.md):

- [00. Selayang Pandang Pemula, Glosarium & Tur UI](docs/study-guide/00-selayang-pandang-pemula.md)
- [01. Infrastruktur Docker, DooD & Skema PostgreSQL](docs/study-guide/01-architecture-and-infrastructure.md)
- [02. LangGraph State Machine, Scanners & Reachability Triage](docs/study-guide/02-langgraph-pipeline-and-scanners.md)
- [03. LiteLLM Routing, Patch Engineering & Two-Stage Sandbox](docs/study-guide/03-llm-patching-and-two-stage-sandbox.md)
- [04. Human-in-the-Loop, Telegram Bot & GitHub PR Delivery](docs/study-guide/04-hitl-github-pr-and-telegram.md)
- [05. Bank Soal Interview, Trade-Off & Studi Kasus Debugging](docs/study-guide/05-interview-qa-and-tradeoffs.md)
