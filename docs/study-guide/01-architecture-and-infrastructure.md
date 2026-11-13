# Langkah 1: Arsitektur Sistem, Infrastruktur & Database

## 1. Topologi Layanan (`docker-compose.yml`)

Sistem berjalan di atas arsitektur microservices tercontainerisasi yang didefinisikan pada [`docker-compose.yml`](file:///d:/projekanaja/security-auditing/docker-compose.yml):

```mermaid
flowchart LR
    User["User / Webhook / Scheduler"] --> Traefik["Traefik Reverse Proxy"]
    Traefik --> AgentCore["security-agent-core (FastAPI + LangGraph)"]
    AgentCore --> DockerSock["Docker Socket (Sibling Sandbox Containers)"]
    AgentCore --> LiteLLM["LiteLLM Proxy Gateway"]
    LiteLLM --> Ollama["Ollama (Local LLM Fallback)"]
    LiteLLM --> Redis["Redis (Routing / Cache)"]
    AgentCore --> Postgres["PostgreSQL (Persistent State)"]
    AgentCore --> N8N["n8n (Optional HITL Webhook)"]
    AgentCore --> GitHub["GitHub REST API & Git"]
    AgentCore --> Telegram["Telegram Bot API"]
```

### Pembagian Jaringan
- `edge-network`: Menghubungkan `traefik` dengan layanan yang terekspos (`security-agent-core`, `n8n`).
- `internal-network`: Jaringan privat internal untuk komunikasi antar service backend (`security-agent-core`, `litellm`, `ollama`, `postgres`, `redis`, `n8n`).

### Peran Tiap Service
1. **`security-agent-core`**: Otak utama sistem. Menjalankan FastAPI web dashboard, LangGraph state machine, Trivy & Semgrep CLI, `TelegramBotService` (long-polling), scheduler scan berkala, serta memicu Docker sandbox.
2. **`litellm`**: Proxy gateway untuk abstraksi model LLM. Mendukung routing berjenjang dan *fallback* otomatis antar provider (Gemini, Claude, OpenAI, Ollama) yang dikonfigurasi di [`litellm-config.yaml`](file:///d:/projekanaja/security-auditing/litellm-config.yaml).
3. **`ollama`**: Runtime LLM self-hosted lokal (misal `qwen2.5-coder:14b` / `7b`) sebagai fallback apabila quota/API cloud bermasalah.
4. **`postgres`**: Penyimpanan persisten seluruh riwayat run, hasil scan, autentikasi OAuth/token, dan daftar repository terjadwal.
5. **`redis`**: Pendukung routing/rate-limit proxy LiteLLM.
6. **`n8n`**: Orkestrator workflow eksternal opsional untuk mode HITL webhook (`strict_hitl_open_pr`).
7. **`traefik`**: Reverse proxy HTTPS/HTTP dengan service discovery label Docker.

---

## 2. Pola Docker-outside-of-Docker (DooD)

Salah satu pertanyaan DevOps/System Design paling penting adalah: **Bagaimana container `security-agent-core` menjalankan container Docker sandbox lain secara aman tanpa Docker-in-Docker (DinD)?**

Implementasinya ada di [`DockerSandboxRunner._build_docker_args`](file:///d:/projekanaja/security-auditing/agent-core/src/sandbox/docker_runner.py#L289-L326):
1. Host socket `/var/run/docker.sock` di-mount ke dalam `security-agent-core`.
2. Runner mendeteksi apakah sedang berjalan di dalam container (`os.path.exists("/.dockerenv")` atau `RUNNING_IN_DOCKER == "true"`).
3. Jika berjalan di dalam container, `docker run` **tidak menggunakan `-v path_lokal:/app`** (karena path internal container berbeda dengan path filesystem host Docker daemon!). Sebaliknya, runner memakai:
   - `--volumes-from security-agent-core`
   - `-w <staging_dir>` (direktori di dalam mount `/app/workspace` yang sudah dibagi antara container dan host)
4. Karena direktori staging (`.sandbox_staging/<uuid>`) berada di bawah `/app/workspace`, sibling container (`node:20-alpine`, `python:3.11-slim`, `composer:2`, `golang:1.22-alpine`) langsung bisa mengakses file yang sama persis.

---

## 3. Penyimpanan Persisten & Real-Time UI Logging

### A. Skema PostgreSQL ([`schema.sql`](file:///d:/projekanaja/security-auditing/agent-core/src/db/schema.sql))
Ada 6 tabel utama:
- `scan_runs` & `vulnerabilities` & `patch_history`: Skema relasional untuk histori audit, temuan per run, serta percobaan patch.
- `pipeline_runs`: Menyimpan snapshot state lengkap eksekusi pipeline (`run_id`, `status`, `stage`, JSONB `steps`, JSONB `state`, JSONB `detected_vulns`, `is_verified`, `pr_url`, `error`) agar saat container restart, riwayat run di Dashboard UI tidak hilang.
- `auth_sessions`: Menyimpan token autentikasi persisten (`github`, `gemini`, `agy_oauth`) dalam database sehingga user tidak perlu login ulang saat restart.
- `scheduled_repositories`: Daftar repository target untuk audit berkala otomatis (`repo_name`, `repo_url`, `default_branch`, `is_active`, `last_scanned_at`, `last_status`).

### B. In-Memory + DB Sync dengan [`StepLogger`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/step_logger.py)
Agar Dashboard UI dapat menampilkan log eksekusi *step-by-step* secara real-time ala GitHub Actions tanpa membebani DB di setiap baris log:
- `StepLogger` menulis log ber-timestamp UTC ke memori `RUNS_STORE[run_id]["steps"]` dengan status `queued` -> `in_progress` -> `completed` / `failed` / `skipped`.
- Sinkronisasi asinkron ke PostgreSQL (`persist_run`) dipicu pada transisi penting (`start_step`, `complete_step`, `fail_step`, serta level `OK`/`ERROR`).

---

## Poin Kunci untuk Menjawab Pertanyaan Interview

- **Kenapa pakai Docker-outside-of-Docker (`--volumes-from`) bukan Docker-in-Docker (`privileged`)?**
  DooD menghindari mode `--privileged` penuh yang berisiko eskalasi container, menghindari overhead storage nested overlayfs, dan memanfaatkan image cache Docker host secara langsung sehingga startup container sandbox jauh lebih cepat.
- **Bagaimana menjaga konsistensi status pipeline jika server crash atau restart?**
  State eksekusi (`steps`, `detected_vulns`, `pr_url`) di-persist ke kolom JSONB pada tabel `pipeline_runs` di PostgreSQL oleh `persist_run`, sehingga UI dan callback Telegram/webhook tetap dapat membaca konteks run sebelumnya.

