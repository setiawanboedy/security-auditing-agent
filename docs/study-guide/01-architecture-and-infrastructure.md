# Langkah 1: Arsitektur Sistem, Infrastruktur, DooD, Database & Deploy

## 1. Susunan Layanan Docker Produksi (`docker-compose.prod.yml`)

Di produksi (VPS **1 vCPU / 2 GB RAM**), stack utama diatur lewat [`docker-compose.prod.yml`](file:///d:/projekanaja/security-auditing/docker-compose.prod.yml) dengan pendekatan **image pre-built dari GHCR** + **Cloudflare Tunnel (`universal`)**, tanpa perlu build ulang atau menjalankan Traefik/service berat yang tidak terpakai:

```mermaid
flowchart LR
    User["User / Browser"] --> CF["Cloudflare Tunnel (cloudflared-tunnel)"]
    CF -->|"network: universal"| AgentCore["security-agent-core (:8000, mem 768m, cpu 0.85)"]
    AgentCore --> DockerSock["Host Docker Socket (/var/run/docker.sock)"]
    AgentCore --> Postgres["PostgreSQL + pgvector (:5432, mem 256m)"]
    AgentCore --> Redis["Redis (:6379, mem 96m)"]
    AgentCore --> GitHub["GitHub REST API & Git"]
    AgentCore --> Telegram["Telegram Bot API (long-polling)"]
    AgentCore -.->|"profile: litellm (opsional)"| LiteLLM["LiteLLM Proxy (:4000)"]
    LiteLLM -.->|"profile: ollama (opsional)"| Ollama["Ollama Local (:11434)"]
    AgentCore -.->|"profile: n8n (opsional)"| N8N["n8n Orchestrator (:5678, localhost only)"]
```

*(Untuk development lokal atau VPS yang memakai **Traefik + Let's Encrypt TLS** dengan build langsung dari source, tetap tersedia [`docker-compose.yml`](file:///d:/projekanaja/security-auditing/docker-compose.yml)).*

### Pembagian Network Docker
- `universal` (`external: true`): Network bersama untuk container `cloudflared-tunnel` dan `security-agent-core` sehingga trafik publik masuk aman lewat Cloudflare Zero Trust Tunnel tanpa membuka port `8000` ke internet.
- `internal-network`: Jalur privat di dalam server buat komunikasi antar backend (`security-agent-core`, `postgres`, `redis`, serta service opsional `litellm`, `ollama`, `n8n`).

### Tugas Tiap Container & Profil Hemat Resource
1. **`security-agent-core`**: Otak utamanya (`ghcr.io/setiawanboedy/security-auditing-agent-core:latest`, dibatasi `768m` RAM / `0.85` CPU). Jalanin Dashboard Web (FastAPI), alur LangGraph, Trivy `v0.76.2` & Semgrep CLI, bot Telegram (long-polling), built-in `CronScheduler`, plus manggil Docker sandbox.
2. **`postgres`**: Database (`pgvector/pgvector:pg16`, dibatasi `256m` RAM, `shared_buffers=128MB`) buat nyimpan riwayat scan, detail temuan, token login OAuth/GitHub, daftar repo terjadwal, dan konfigurasi cron.
3. **`redis`**: Cache/antrean ringan (`redis:7-alpine`, dibatasi `96m` RAM / `--maxmemory 64mb`).
4. **`litellm` *(profile `litellm`)*:** Proxy gerbang AI ([`litellm-config.yaml`](file:///d:/projekanaja/security-auditing/litellm-config.yaml)). Otomatis dinyalakan **hanya** jika `LLM_PROVIDER=litellm` (atau `--with-litellm`); jika pakai `LLM_PROVIDER=agy`, tidak dijalankan sehingga menghemat ~500 MB RAM.
5. **`n8n` *(profile `n8n`)*:** Mesin workflow opsional (port `127.0.0.1:5678`, dibatasi `384m` RAM / `NODE_OPTIONS=--max-old-space-size=256`). Karena cron & Telegram sudah ada langsung di `security-agent-core`, secara default `ENABLE_N8N=false`.
6. **`ollama` *(profile `ollama`)*:** AI lokal opsional untuk fallback offline (bisa diaktifkan dengan `--with-ollama`).

---

## 2. Skema Docker-outside-of-Docker (DooD)

Salah satu pertanyaan DevOps yang paling sering keluar di interview: **Gimana caranya container `security-agent-core` nyalain container sandbox lain tanpa pakai Docker-in-Docker (DinD)?**

```mermaid
flowchart TB
    subgraph HostOS["Host OS / WSL2 / VPS"]
        DockerDaemon["Host Docker Daemon (/var/run/docker.sock)"]
        StagingVol["Named Volume: secbot_sandbox_staging"]
    end

    subgraph AgentContainer["Container: security-agent-core"]
        CLI["docker-ce-cli (tanpa dockerd)"]
        Runner["DockerSandboxRunner (_build_docker_args)"]
        AgentWS["Mounted /sandbox_staging/run-uuid"]
        CLI -->|"Kirim docker run via socket"| DockerDaemon
        Runner --> CLI
    end

    subgraph SiblingContainer["Sibling Container: node:20-alpine / python:3.11-slim"]
        TestProc["Stage 1: bridge install | Stage 2: --network none test"]
        MountedWS["-v secbot_sandbox_staging:/sandbox_staging (-w run-dir)"]
    end

    StagingVol ---|"Dedicated staging mount"| AgentWS
    DockerDaemon -->|"Nyalain sibling container"| SiblingContainer
    AgentWS -.->|"Berbagi staging volume terisolasi"| MountedWS
```

Cara mainnya di [`DockerSandboxRunner._build_docker_args`](file:///d:/projekanaja/security-auditing/agent-core/src/sandbox/docker_runner.py#L337-L386):
1. Socket Docker server host (`/var/run/docker.sock`) di-mount ke dalam `security-agent-core`, dan image-nya cuma install `docker-ce-cli` (nggak install daemon `dockerd`).
2. Runner ngecek apakah lagi jalan di dalam container lewat `_is_running_in_container()` (`/.dockerenv` atau `RUNNING_IN_DOCKER == "true"`).
3. Supaya container sandbox **tidak ikut mewarisi mount sensitif** (`.env`, `.gemini-session`, `/var/run/docker.sock`) milik `security-agent-core`, [`docker-compose.yml`](file:///d:/projekanaja/security-auditing/docker-compose.yml) menyediakan named volume khusus `secbot_sandbox_staging` yang di-mount ke `/sandbox_staging`.
4. Perintah `docker run` memasang `-v secbot_sandbox_staging:/sandbox_staging:rw -w /sandbox_staging/run-<id>` (dengan fallback otomatis ke `--volumes-from security-agent-core` kalau staging volume tidak diset), ditambah flag hardening `--cap-drop=ALL` dan `--security-opt=no-new-privileges:true`.
5. Hasilnya, container sandbox baru (`node:20-alpine`, `python:3.11-slim`, `composer:2`, `golang:1.22-alpine`) tetap nyala ngebut dengan image cache host tanpa mengekspos kredensial maupun Docker socket agent.

---

## 3. Penyimpanan Database & Live UI Logging

### A. Diagram Tabel PostgreSQL ([`schema.sql`](file:///d:/projekanaja/security-auditing/agent-core/src/db/schema.sql))

```mermaid
erDiagram
    scan_runs ||--o{ vulnerabilities : "has many"
    vulnerabilities ||--o{ patch_history : "has attempts"

    scan_runs {
        serial id PK
        text repo_url
        text repo_name
        varchar target_branch
        varchar status
        text error_message
    }

    vulnerabilities {
        serial id PK
        integer scan_run_id FK
        varchar vuln_id
        varchar source
        varchar severity
        text target_file
        boolean is_reachable
        varchar status
        text pr_url
    }

    patch_history {
        serial id PK
        integer vulnerability_id FK
        integer attempt_number
        text generated_diff
        boolean test_passed
    }

    pipeline_runs {
        varchar run_id PK
        varchar repo_name
        varchar status
        varchar stage
        jsonb steps
        jsonb state
        jsonb detected_vulns
        boolean is_verified
        text pr_url
    }

    auth_sessions {
        varchar provider PK
        text token
        varchar auth_type
        jsonb account_info
    }

    scheduled_repositories {
        varchar repo_name PK
        text repo_url
        varchar default_branch
        boolean is_active
        timestamp last_scanned_at
        varchar last_status
    }

    scheduler_config {
        varchar id PK
        boolean enabled
        varchar cron_expr
        varchar timezone
        timestamp last_run_at
        varchar last_run_status
    }
```

### B. Simpan di Memori + DB dengan [`StepLogger`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/step_logger.py)
Supaya Dashboard bisa nampilin log berjalan ala GitHub Actions secara real-time tapi database nggak jebol gara-gara query terus tiap baris log:
- `StepLogger` nulis log ber-timestamp UTC dulu ke memori `RUNS_STORE[run_id]["steps"]` (`queued` -> `in_progress` -> `completed` / `failed` / `skipped`).
- Sinkronisasi asinkron ke PostgreSQL (`persist_run` ke tabel `pipeline_runs`) baru dipanggil di momen penting (`start_step`, `complete_step`, `fail_step`, atau log `OK`/`ERROR`).

---

## 4. Build di GitHub & Deploy Idempotent di VPS ([`deploy-prod.sh`](file:///d:/projekanaja/security-auditing/deploy-prod.sh))

Alur produksi mengikuti pola CI-build -> GHCR -> VPS pull tanpa membebani CPU/RAM VPS dengan build image di server:

1. **Build di GitHub Actions ([`docker-build.yml`](file:///d:/projekanaja/security-auditing/.github/workflows/docker-build.yml))**:
   - Otomatis terpicu saat push ke branch `master`/`main` (atau manual `workflow_dispatch`), membangun [`agent-core/Dockerfile`](file:///d:/projekanaja/security-auditing/agent-core/Dockerfile) (dengan cache GHA dan pengecualian [`.dockerignore`](file:///d:/projekanaja/security-auditing/agent-core/.dockerignore)), lalu mem-push ke `ghcr.io/setiawanboedy/security-auditing-agent-core:latest` dan `:<sha>`.
2. **Deploy Idempotent di VPS ([`deploy-prod.sh`](file:///d:/projekanaja/security-auditing/deploy-prod.sh))**:
   - **Auto-Secret & Proteksi Produksi**: Jika `.env` belum ada, menyalin `.env.example`, membuat secret acak (`POSTGRES_PASSWORD`, `N8N_BASIC_AUTH_PASSWORD`, `N8N_ENCRYPTION_KEY`, `LITELLM_MASTER_KEY`, `DASHBOARD_AUTH_TOKEN`, `N8N_CALLBACK_SECRET`, `TELEGRAM_WEBHOOK_SECRET`), mengatur `ENABLE_WEB_TERMINAL=false`, dan mengunci izin file `600`.
   - **Pull Idempotent (Hemat Bandwidth & Waktu)**:
     - Base image (`postgres`, `redis`, serta service opsional bila diaktifkan) hanya di-pull jika belum ada di Docker lokal (`--pull-all` untuk memaksa pull ulang, `--no-pull` untuk mode offline).
     - Image `security-agent-core` dicek digest remote GHCR-nya terlebih dahulu (`get_ghcr_remote_digest`): jika sama dengan `RepoDigests` lokal, `pull` dilewati; jika pull default GHCR gagal karena kredensial Docker lokal kadaluarsa, otomatis fallback ke pull anonim sementara (`DOCKER_CONFIG` temporary).
   - **Cloudflare Tunnel & Network `universal`**: Otomatis membuat network external `universal`, menyalakan/menghubungkan container `cloudflared-tunnel` jika `CLOUDFLARE_TUNNEL_TOKEN` diisi, dan langsung memvalidasi kesiapan `postgres` serta endpoint `/health`.
   - **Tutup Celah Port Docker vs UFW**: Di Linux, port Docker yang dipublish ke `0.0.0.0` menembus UFW. Karena itu [`docker-compose.prod.yml`](file:///d:/projekanaja/security-auditing/docker-compose.prod.yml) mengikat semua port lokal (`8000`, `5678`, `11434`) langsung ke `127.0.0.1` — trafik publik hanya lewat Cloudflare Tunnel (`http://security-agent-core:8000`).
   - **Alternatif Traefik / Maintenance**: [`deploy.sh`](file:///d:/projekanaja/security-auditing/deploy.sh) tetap tersedia untuk perintah `status`, `logs`, `restart`, `backup` (`pg_dump` gzip ke `./backups/`), `down`, maupun mode `--prod` atau mode Traefik (`docker-compose.yml` + `docker-compose.prod.override.yml`).

---

## Bekal Jawaban Interview

- **Kenapa pilih Docker-outside-of-Docker (`secbot_sandbox_staging`) dibanding Docker-in-Docker (`privileged`)?**
  DooD nggak butuh mode `--privileged` yang berisiko jebol ke kernel host, nggak kena overhead storage berlapis, dan langsung pakai cache image Docker host jadi eksekusi container sandbox jauh lebih cepat — ditambah isolasi named volume supaya `.env` dan socket Docker agen tidak terbaca oleh container sandbox.
- **Gimana menjaga status pipeline nggak hilang kalau server restart?**
  State eksekusi (`steps`, `detected_vulns`, `pr_url`) dan jadwal cron (`scheduler_config`) selalu di-persist ke PostgreSQL, jadi histori UI, cron, dan tombol callback Telegram tetap jalan normal setelah restart.
- **Gimana ngamanin port internal Docker dan menghemat resource di VPS 1 vCPU / 2 GB RAM?**
  Semua port admin di `docker-compose.prod.yml` diikat ke `127.0.0.1` sementara akses publik lewat Cloudflare Tunnel di network `universal`. Service berat seperti `litellm`, `n8n`, dan `ollama` dipindah ke profile opsional (cron & Telegram sudah built-in di `agent-core`), plus pembatasan `mem_limit`/`cpus` agar tidak memicu OOM atau swap thrashing.
