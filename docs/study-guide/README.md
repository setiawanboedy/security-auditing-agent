# Panduan Belajar & Persiapan Interview: Autonomous Security Auditing & Auto-Remediation Bot

Dokumen ini disusun bertahap sebagai materi belajar mendalam mengenai arsitektur, alur data, keputusan desain, *trade-off*, serta skenario *troubleshooting* nyata dari sistem auditor keamanan otonom di repository ini.

---

## Ringkasan 30 Detik (Elevator Pitch untuk Interview)

> "Saya membangun **Autonomous Security Auditing & Auto-Remediation Bot** berbasis **LangGraph** dan **FastAPI**. Sistem ini memindai repository target menggunakan **Trivy (SCA)** dan **Semgrep (SAST)** untuk mencari kerentanan `HIGH`/`CRITICAL`, menyaring *false positive* lewat **Reachability Triage** agar hanya dependensi yang benar-benar di-import di source code yang diproses, menghasilkan patch minimal lewat LLM (**LiteLLM** / **AGY**), lalu memverifikasinya secara aman menggunakan **Two-Stage Isolated Docker Sandbox** (install dependensi terisolasi pada tahap 1, lalu test/build offline `--network none` pada tahap 2) dengan **Reflection Loop**. Setelah lolos verifikasi, agent menggabungkan perbaikan (*bundled remediation*) menjadi satu **GitHub Pull Request** dan mengirim notifikasi **Human-in-the-Loop (HITL)** melalui **Telegram Bot** agar engineer bisa meninjau dan me-merge langsung dengan satu klik."

---

## Peta Belajar Per Langkah

1. **[Langkah 1: Arsitektur Sistem, Infrastruktur & Database](file:///d:/projekanaja/security-auditing/docs/study-guide/01-architecture-and-infrastructure.md)**
   - Topologi Docker Compose (`traefik`, `security-agent-core`, `litellm`, `ollama`, `postgres`, `redis`, `n8n`).
   - Pola *Docker-outside-of-Docker* untuk mengeksekusi sandbox dari dalam container.
   - Skema PostgreSQL, `RUNS_STORE`, dan real-time logging via `StepLogger`.

2. **[Langkah 2: LangGraph State Machine, Scanners & Reachability Triage](file:///d:/projekanaja/security-auditing/docs/study-guide/02-langgraph-pipeline-and-scanners.md)**
   - Mengapa arsitektur memakai graf siklik (`StateGraph` 7 node) dibanding pipeline linear biasa.
   - Cara kerja `TrivyScanner`, `SemgrepScanner`, dan `ReachabilityAnalyzer` untuk mengurangi *alert fatigue*.

3. **[Langkah 3: AI Patch Engineering, Two-Stage Sandbox & Reflection Loop](file:///d:/projekanaja/security-auditing/docs/study-guide/03-llm-patching-and-two-stage-sandbox.md)**
   - Mekanisme `patch_generation_node` (remapping lockfile, deduplikasi, batas batch, validasi mutasi file).
   - Desain keamanan **Two-Stage Isolated Sandbox** dan mekanisme retry berbasis `stderr`.

4. **[Langkah 4: Bundled GitHub PR, HITL Workflow & Telegram Bot](file:///d:/projekanaja/security-auditing/docs/study-guide/04-hitl-github-pr-and-telegram.md)**
   - Mode `auto_pr_approve_merge` vs `strict_hitl_open_pr`.
   - Otomatisasi Git branch, `GitHubClient`, dashboard UI (step pipeline ala GitHub Actions), dan Telegram Bot + mitigasi timeout TLS.

5. **[Langkah 5: Bank Soal Interview, Trade-Off & Studi Kasus Debugging](file:///d:/projekanaja/security-auditing/docs/study-guide/05-interview-qa-and-tradeoffs.md)**
   - Pertanyaan kritis yang sering ditanyakan interviewer System Design, Security, DevOps, dan AI Engineering beserta jawaban dan batasan jujur sistem saat ini.

---

## Fakta & Angka Kunci di Codebase (Untuk Referensi Cepat)

| Komponen | Nilai / Konfigurasi Aktual | Lokasi Implementasi |
| :--- | :--- | :--- |
| Framework Orkestrasi | LangGraph (`StateGraph`, 7 node) | [`workflow.py`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/workflow.py) |
| Backend API & UI | FastAPI (`port 8000`) + Dashboard HTML | [`main.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/main.py) |
| Severity yang Diproses | `HIGH` dan `CRITICAL` | [`trivy.py`](file:///d:/projekanaja/security-auditing/agent-core/src/scanners/trivy.py), [`semgrep.py`](file:///d:/projekanaja/security-auditing/agent-core/src/scanners/semgrep.py) |
| Batas Patch per Bundled PR | Default `10` (`max_bundled_vulns`) | [`config.py`](file:///d:/projekanaja/security-auditing/agent-core/src/config.py#L33) |
| Batas Reflection Loop | Default `3` (`max_retries`) | [`state.py`](file:///d:/projekanaja/security-auditing/agent-core/src/schemas/state.py#L46) |
| Limit Resource Sandbox | RAM `1024m` (test) / `2048m` (install), CPU `1.5`, PID `100` | [`docker_runner.py`](file:///d:/projekanaja/security-auditing/agent-core/src/sandbox/docker_runner.py) |
| Timeout LLM CLI (`AgyClient`) | `180` detik (`MAX_SAFE_FILE_CHARS = 75_000`) | [`agy_client.py`](file:///d:/projekanaja/security-auditing/agent-core/src/llm/agy_client.py#L100-L187) |
| Retry Pengiriman Telegram | `3` percobaan, client `httpx` terpisah `20s`, exponential backoff | [`telegram_bot.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/telegram_bot.py#L98-L152) |

