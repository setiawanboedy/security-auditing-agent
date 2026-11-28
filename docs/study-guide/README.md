# Panduan Belajar & Persiapan Interview: Autonomous Security Auditing Bot

Kumpulan catatan belajar ini dibuat bertahap supaya kamu bisa paham cara kerja sistem auditor keamanan otomatis di repo ini dari nol sampai siap menjawab pertanyaan teknis saat interview.

---

## Ringkasan 30 Detik (Buat Jawab "Ceritakan Proyek Ini")

> "Saya bikin **Autonomous Security Auditing & Auto-Remediation Bot** pakai **LangGraph** dan **FastAPI**. Bot ini nge-scan repo GitHub target pakai **Trivy (SCA)** dan **Semgrep (SAST)** untuk nyari celah keamanan `HIGH`/`CRITICAL`, terus disaring dulu pakai **Reachability Triage** supaya library yang sebenarnya nggak pernah dipakai di kode nggak ikut bikin spam. Untuk temuan yang beneran kepakai, AI (**LiteLLM** atau **AGY**) bikin patch minimal, lalu diuji aman di **Two-Stage Isolated Docker Sandbox** (tahap 1 install library di ruang terpisah, tahap 2 jalankan test/build secara offline `--network none`) lengkap sama **Reflection Loop** kalau test-nya gagal. Terakhir, semua perbaikan digabung ke satu **GitHub Pull Request** (*bundled PR*) dan dikirim ke **Telegram Bot** supaya engineer tinggal review lalu klik setuju buat di-merge."

---

## Alur Lengkap dari Awal Sampai Akhir

```mermaid
sequenceDiagram
    actor User as Engineer / Scheduler
    participant API as FastAPI + LangGraph (security-agent-core)
    participant Scan as Trivy + Semgrep CLI
    participant LLM as LiteLLM / AGY
    participant DooD as Sibling Sandbox (Docker)
    participant GH as GitHub API
    participant TG as Telegram Bot API
    participant DB as PostgreSQL

    User->>API: Trigger /scan atau Dashboard atau Scheduler
    API->>DB: Simpan status RUNNING
    API->>Scan: Clone/Fetch lalu scan SCA dan SAST
    Scan-->>API: Raw findings (HIGH / CRITICAL)
    API->>LLM: Triage kontekstual untuk temuan SCA yang ke-import
    LLM-->>API: Actionable reachable list
    loop Maksimal 3 kali (Reflection Loop)
        API->>LLM: Bikin patch per item (maks 10 issue per batch)
        LLM-->>API: Isi file revisi
        API->>DooD: Stage 1 install dependensi (--ignore-scripts)
        API->>DooD: Stage 2 test / build fallback (--network none)
        DooD-->>API: Exit code + stdout / stderr
    end
    API->>GH: Push branch batch + Bikin Pull Request
    GH-->>API: PR URL (#number)
    API->>TG: Kirim tombol APPROVE and MERGE atau CLOSE PR
    User->>TG: Klik APPROVE and MERGE
    TG->>GH: Squash merge PR
    API->>DB: Update status PR_MERGED
```

---

## Urutan Belajar Langkah Demi Langkah

0. **[Langkah 0: Selayang Pandang & Kamus Pemula](file:///d:/projekanaja/security-auditing/docs/study-guide/00-selayang-pandang-pemula.md)**
   - Gambaran gampang cara kerja aplikasi, arti istilah teknis (`CVE`, `SCA`/`SAST`, `Reachability`, `Lockfile`, `DooD`, `HITL`), tur menu Dashboard & Telegram, contoh kasus nyata 1 perbaikan, dan peta folder kode.

1. **[Langkah 1: Arsitektur, Infrastruktur Docker, DooD, Database & Deploy](file:///d:/projekanaja/security-auditing/docs/study-guide/01-architecture-and-infrastructure.md)**
   - Susunan container produksi di [`docker-compose.prod.yml`](file:///d:/projekanaja/security-auditing/docker-compose.prod.yml) (GHCR image, Cloudflare Tunnel `universal`, profile opsional `n8n`/`litellm`/`ollama`, limit resource 1 vCPU / 2 GB RAM) serta alternatif lokal/Traefik di [`docker-compose.yml`](file:///d:/projekanaja/security-auditing/docker-compose.yml).
   - Cara kerja *Docker-outside-of-Docker* (`secbot_sandbox_staging`).
   - Diagram database PostgreSQL (termasuk `scheduler_config`), `RUNS_STORE`, `StepLogger`, dan script deploy idempotent [`deploy-prod.sh`](file:///d:/projekanaja/security-auditing/deploy-prod.sh) / [`deploy.sh`](file:///d:/projekanaja/security-auditing/deploy.sh).

2. **[Langkah 2: LangGraph State Machine, Scanners & Reachability Triage](file:///d:/projekanaja/security-auditing/docs/study-guide/02-langgraph-pipeline-and-scanners.md)**
   - Alasan pakai graf siklik (`StateGraph` 7 node) dibanding script biasa.
   - Cara kerja `TrivyScanner`, `SemgrepScanner`, dan alur saringan `ReachabilityAnalyzer`.

3. **[Langkah 3: AI Patch Engineering, Two-Stage Sandbox & Reflection Loop](file:///d:/projekanaja/security-auditing/docs/study-guide/03-llm-patching-and-two-stage-sandbox.md)**
   - Routing & cadangan otomatis `LiteLLM` (`triage-model` / `patch-model` -> backup cloud -> Ollama lokal).
   - Cara kerja `patch_generation_node` dan keamanan **Two-Stage Isolated Sandbox**.

4. **[Langkah 4: Bundled GitHub PR, Alur HITL & Telegram Bot](file:///d:/projekanaja/security-auditing/docs/study-guide/04-hitl-github-pr-and-telegram.md)**
   - Beda mode `auto_pr_approve_merge` dan `strict_hitl_open_pr`.
   - Cara kerja `TelegramBotService` (polling vs kirim pesan pakai client terpisah), GitHub OAuth Logout + `prompt=select_account`, Dashboard UI ala GitHub Actions, dan built-in cron scheduler multi-repo tanpa `n8n`.

5. **[Langkah 5: Bank Soal Interview, Trade-Off & Kasus Debugging Nyata](file:///d:/projekanaja/security-auditing/docs/study-guide/05-interview-qa-and-tradeoffs.md)**
   - Kumpulan pertanyaan yang sering keluar saat interview (System Design, AppSec, LLM, DevOps/Produksi) plus 3 cerita debugging nyata di proyek ini.

---

## Cheat Sheet Angka & Konfigurasi Penting

| Bagian | Setting / Angka Aktual | File Sumber |
| :--- | :--- | :--- |
| Orkestrasi Alur | LangGraph (`StateGraph`, 7 node) | [`workflow.py`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/workflow.py) |
| Web Server & UI | FastAPI (`port 8000`) + Dashboard HTML | [`main.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/main.py) |
| Build Image CI | GitHub Actions -> GHCR (`security-auditing-agent-core:latest`) | [`docker-build.yml`](file:///d:/projekanaja/security-auditing/.github/workflows/docker-build.yml) |
| Deploy Produksi | Pull GHCR idempotent + Cloudflare Tunnel (`universal`) + port `127.0.0.1` | [`deploy-prod.sh`](file:///d:/projekanaja/security-auditing/deploy-prod.sh), [`docker-compose.prod.yml`](file:///d:/projekanaja/security-auditing/docker-compose.prod.yml) |
| Cron Terjadwal | Built-in `CronScheduler` (default `0 2 * * *` `Asia/Makassar`) | [`cron.py`](file:///d:/projekanaja/security-auditing/agent-core/src/scheduler/cron.py) |
| Level Bug yang Diambil | `HIGH` dan `CRITICAL` saja | [`trivy.py`](file:///d:/projekanaja/security-auditing/agent-core/src/scanners/trivy.py), [`semgrep.py`](file:///d:/projekanaja/security-auditing/agent-core/src/scanners/semgrep.py) |
| Maksimal Issue per PR | Default `10` (`max_bundled_vulns`) | [`config.py`](file:///d:/projekanaja/security-auditing/agent-core/src/config.py#L35) |
| Maksimal Coba Ulang | Default `3` kali (`max_retries`) | [`state.py`](file:///d:/projekanaja/security-auditing/agent-core/src/schemas/state.py#L46) |
| Batas Resource Sandbox | Prod `512m` (`768m` install), CPU `0.8` (di-clamp ke CPU host), PID `100` | [`docker_runner.py`](file:///d:/projekanaja/security-auditing/agent-core/src/sandbox/docker_runner.py) |
| Timeout LLM CLI (`AgyClient`) | `180` detik (`MAX_SAFE_FILE_CHARS = 75_000`) | [`agy_client.py`](file:///d:/projekanaja/security-auditing/agent-core/src/llm/agy_client.py#L100-L187) |
| Retry Kirim Telegram | `3` kali, client `httpx` terpisah `20s`, exponential backoff | [`telegram_bot.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/telegram_bot.py#L114-L169) |
