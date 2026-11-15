# Langkah 1: Arsitektur Sistem, Infrastruktur, DooD, Database & Deploy

## 1. Susunan Layanan Docker (`docker-compose.yml`)

Semua layanan jalan bareng pakai container yang diatur di [`docker-compose.yml`](file:///d:/projekanaja/security-auditing/docker-compose.yml):

```mermaid
flowchart LR
    User["User / Webhook / Scheduler"] --> Traefik["Traefik Reverse Proxy (80/443)"]
    Traefik --> AgentCore["security-agent-core (FastAPI + LangGraph :8000)"]
    Traefik --> N8N["n8n Orchestrator (:5678)"]
    AgentCore --> DockerSock["Host Docker Socket (/var/run/docker.sock)"]
    AgentCore --> LiteLLM["LiteLLM Proxy (:4000)"]
    LiteLLM --> Ollama["Ollama Local Fallback (profile ollama :11434)"]
    LiteLLM --> Redis["Redis (:6379)"]
    AgentCore --> Postgres["PostgreSQL + pgvector (:5432)"]
    AgentCore --> N8N
    AgentCore --> GitHub["GitHub REST API & Git"]
    AgentCore --> Telegram["Telegram Bot API"]
```

### Pembagian Network Docker
- `edge-network`: Jalur luar yang nyambungin `traefik` ke layanan web yang bisa dibuka user (`security-agent-core`, `n8n`).
- `internal-network`: Jalur privat di dalam server buat komunikasi antar backend (`security-agent-core`, `litellm`, `ollama`, `postgres`, `redis`, `n8n`).

### Tugas Tiap Container
1. **`security-agent-core`**: Otak utamanya. Jalanin Dashboard Web (FastAPI), alur LangGraph, Trivy & Semgrep CLI, bot Telegram (long-polling), scheduler scan berkala, plus manggil Docker sandbox.
2. **`litellm`**: Proxy gerbang AI. Tugasnya nyambungin dan otomatis mindahin ke AI cadangan (Gemini, Claude, OpenAI, Ollama) sesuai aturan di [`litellm-config.yaml`](file:///d:/projekanaja/security-auditing/litellm-config.yaml).
3. **`ollama`**: AI lokal yang jalan di server sendiri (profile opsional `ollama`, misalnya `qwen2.5-coder:14b` / `7b`) buat jaga-jaga kalau API AI cloud lagi limit atau mati.
4. **`postgres`**: Database buat nyimpan riwayat scan, detail temuan, token login OAuth/GitHub, dan daftar repo terjadwal.
5. **`redis`**: Dipakai LiteLLM buat ngecek rate-limit dan atur routing antrean request AI.
6. **`n8n`**: Mesin workflow tambahan (opsional) kalau pakai mode persetujuan via webhook (`strict_hitl_open_pr`).
7. **`traefik`**: Reverse proxy HTTPS/HTTP otomatis (urus sertifikat SSL Let's Encrypt) buat jalur masuk domain produksi.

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
```

### B. Simpan di Memori + DB dengan [`StepLogger`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/step_logger.py)
Supaya Dashboard bisa nampilin log berjalan ala GitHub Actions secara real-time tapi database nggak jebol gara-gara query terus tiap baris log:
- `StepLogger` nulis log ber-timestamp UTC dulu ke memori `RUNS_STORE[run_id]["steps"]` (`queued` -> `in_progress` -> `completed` / `failed` / `skipped`).
- Sinkronisasi asinkron ke PostgreSQL (`persist_run` ke tabel `pipeline_runs`) baru dipanggil di momen penting (`start_step`, `complete_step`, `fail_step`, atau log `OK`/`ERROR`).

---

## 4. Deploy ke Server Produksi Pakai Satu Script ([`deploy.sh`](file:///d:/projekanaja/security-auditing/deploy.sh))

Biar nggak ribet setup manual di VPS (Ubuntu/Debian), [`deploy.sh`](file:///d:/projekanaja/security-auditing/deploy.sh) mengurus semuanya dari satu file:
- **Perintah yang ada**: `deploy` (default), `update` (`git pull --ff-only` + rebuild), `status`, `logs`, `restart`, `backup` (`pg_dump` gzip ke `./backups/`), dan `down`.
- **Auto-Secret & Validasi `.env`**: Kalau `.env` belum ada, otomatis copy dari `.env.example` dan generate password acak buat Postgres, n8n, serta `LITELLM_MASTER_KEY` dengan hak akses `600`. Script bakal nolak jalan kalau secret masih berupa placeholder (kecuali dikasih `--allow-insecure`).
- **Tutup Celah Port Docker vs UFW**: Di Linux, port yang di-publish Docker (`8000`, `5678`) bisa nembus firewall UFW. Jadi script bikin file `docker-compose.prod.override.yml` (pakai `!override` buat Compose >= 2.24) supaya port admin cuma nempel di `127.0.0.1`, sedangkan akses dari luar wajib lewat Traefik (`80`/`443`).
- **Aturan Domain vs IP**: Kalau `--domain` diisi nama domain, n8n dapet subdomain `n8n.<domain>`; kalau diisi IP VPS doang, n8n dibikin privat (buka lewat SSH tunnel port `5678`) karena Traefik nggak bisa naruh dua router di satu IP yang sama.

---

## Bekal Jawaban Interview

- **Kenapa pilih Docker-outside-of-Docker (`--volumes-from`) dibanding Docker-in-Docker (`privileged`)?**
  DooD nggak butuh mode `--privileged` yang berisiko jebol ke kernel host, nggak kena overhead storage berlapis, dan langsung pakai cache image Docker host jadi eksekusi container sandbox jauh lebih cepat.
- **Gimana menjaga status pipeline nggak hilang kalau server restart?**
  State eksekusi (`steps`, `detected_vulns`, `pr_url`) selalu di-persist ke kolom JSONB di tabel `pipeline_runs` PostgreSQL, jadi histori UI dan tombol callback Telegram tetap jalan normal setelah restart.
- **Gimana ngamanin port internal Docker di server VPS?**
  Lewat `docker-compose.prod.override.yml`, port `8000`, `5678`, dan `11434` diikat ke `127.0.0.1` supaya nggak bisa diakses langsung dari internet lewat celah iptables Docker; publik cuma masuk lewat Traefik (`80`/`443`).
