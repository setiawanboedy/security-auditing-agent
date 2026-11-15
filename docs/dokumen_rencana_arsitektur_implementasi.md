# Technical Specification & Project Plan: Autonomous Security Auditing & Auto-Remediation Bot

## 1. Ringkasan Eksekutif (Executive Summary)

**Autonomous Security Auditing & Auto-Remediation Bot** adalah sistem otomatisasi berbasis AI Agent yang dirancang untuk memindai, menganalisis, dan memperbaiki kerentanan keamanan pada repositori kode (SCA & SAST). 

Sistem ini berjalan di lingkungan **VPS/Docker** menggunakan arsitektur modular yang menggabungkan:
- **n8n**: Sebagai scheduler, event orchestrator, dan antarmuka *Human-in-the-Loop* (Slack/Telegram).
- **LangGraph & FastAPI**: Sebagai state machine penalaran agen (*reasoning engine*) dan orkestrator alat (*tool execution*).
- **Trivy & Semgrep**: Sebagai scanner statis deterministik untuk dependensi dan kode sumber.
- **LiteLLM Proxy**: Sebagai gateway model cerdas dengan load-balancing, token-budgeting, dan *fallback logic*.
- **Ephemeral Sandbox (Docker/Podman)**: Runner terisolasi untuk memverifikasi unit test sebelum membuat Pull Request.

---

## 2. Diagram Topologi Sistem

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

## 3. Komponen Arsitektur & Stack Teknis

| Komponen | Teknologi | Peran & Tanggung Jawab |
| :--- | :--- | :--- |
| **Ingress & Proxy** | Traefik v3 | Reverse proxy, manajemen SSL otomatis, proteksi webhook internal. |
| **Orchestrator** | n8n (Community Edition) | Menjalankan jadwal scan, dispatch task ke Agent Core, dan menangani callback interaktif dari Telegram/Slack. |
| **Core Agent** | Python 3.11+, LangGraph, FastAPI | Mengelola siklus hidup agen, *state machine*, parsing log scanner, dan strategi perbaikan kode. |
| **Scanner CLI** | Trivy, Semgrep OSS | Ekstraksi CVE dependensi dan pemindaian pola rentan SAST deterministik tanpa pemborosan token LLM. |
| **Model Gateway** | LiteLLM Proxy | Gateway API terpusat: routing ke Claude 3.5/3.7 Sonnet (primary), GPT-4o-mini/Gemini Flash (triage), atau Ollama (Qwen 2.5 Coder). |
| **Execution Sandbox** | Docker Engine / Rootless Podman | Menjalankan test suite aplikasi target (`npm test`, `pytest`) secara terisolasi tanpa akses internet luar. |
| **State & Database** | PostgreSQL 16 + pgvector | Menyimpan riwayat vulnerability, cache AST/repo metadata, audit log, dan LangGraph checkpoint state. |
| **Message Broker** | Redis 7 | Mengelola antrian n8n queue mode dan caching hasil analisis LLM. |

---

## 4. Desain State Machine (LangGraph)

### 4.1 Schema Data State
```python
from typing import List, Dict, Optional, Annotated
from pydantic import BaseModel, Field
import operator

class VulnerabilityItem(BaseModel):
    vuln_id: str                   # e.g., "CVE-2024-21538" atau "semgrep.sql-injection"
    source: str                    # "trivy" | "semgrep"
    severity: str                  # "HIGH" | "CRITICAL"
    target_file: str               # File path yang terdampak
    description: str               # Ringkasan dampak kerentanan
    package_name: Optional[str]    # Untuk SCA
    installed_version: Optional[str]
    fixed_version: Optional[str]
    is_reachable: bool = False     # Ditentukan oleh tahap Reachability Triage

class SecurityAgentState(BaseModel):
    repo_url: str
    repo_name: str
    target_branch: str
    work_dir: str
    detected_vulns: List[VulnerabilityItem] = []
    active_vuln: Optional[VulnerabilityItem] = None
    generated_diff: Optional[str] = None
    test_output: Optional[str] = None
    retry_count: int = 0
    max_retries: int = 3
    is_verified: bool = False
    human_approved: bool = False
    pr_url: Optional[str] = None
    error_message: Optional[str] = None
```

### 4.2 Alur Eksekusi Node

1. **`clone_and_scan_node`**:
   - Menjalankan shallow clone repository target.
   - Mengeksekusi Trivy CLI & Semgrep CLI ke output JSON.
   - Memfilter hanya tingkat keparahan `HIGH` dan `CRITICAL`.
2. **`reachability_triage_node`**:
   - Mengevaluasi apakah fungsi/pustaka yang rentan benar-benar dipanggil di codebase.
   - Menggunakan model ringan (*Fast Tier: Gemini Flash / Qwen 2.5 Coder 14B*) untuk membaca call-tree/AST.
   - Menyingkirkan *false positives* (dead dependencies).
3. **`patch_generation_node`**:
   - Menggunakan model penalaran tinggi (*Deep Tier: Claude 3.5/3.7 Sonnet*).
   - Menuliskan perubahan pada file dependensi atau sanitasi kode aplikasi.
   - Mempertahankan gaya penulisan kode asli (*code style*) proyek target.
4. **`sandbox_verification_node`**:
   - Mengaplikasikan patch lokal ke branch baru (`fix/{vuln-id}`).
   - Me-*mount* source code ke container sandbox ephemeral dengan flag `--network none`.
   - Mengeksekusi unit test runner (`pytest`, `npm test`, `go test`).
5. **`reflection_and_retry_node`**:
   - Jika test gagal, output error ditangkap dan disuntikkan kembali ke LLM.
   - LLM merevisi diff perbaikan. Siklus ini dibatasi maksimal 3 kali untuk mencegah infinite loop dan keborosan token.
6. **`human_approval_gate`**:
   - Mengirim webhook ke n8n berisi diff ringkas, status test pass, dan tombol interaktif Telegram.
   - Menghentikan proses sementara (menunggu webhook callback persetujuan).
7. **`pr_delivery_node`**:
   - Melakukan `git push` ke remote repository.
   - Membuka PR melalui GitHub/GitLab REST API lengkap dengan laporan CVE, checklist mitigasi, dan log hasil pengujian.

---

## 5. Rencana Konfigurasi Deployment (Docker Compose)

Berikut spesifikasi arsitektur container terintegrasi yang akan diterapkan pada VPS:

```yaml
version: "3.8"

services:
  # --- Reverse Proxy Layer ---
  traefik:
    image: traefik:v3.1
    container_name: traefik
    restart: unless-stopped
    command:
      - "--providers.docker=true"
      - "--providers.docker.exposedbydefault=false"
      - "--entrypoints.websecure.address=:443"
      - "--certificatesresolvers.myresolver.acme.tlschallenge=true"
      - "--certificatesresolvers.myresolver.acme.email=admin@example.com"
      - "--certificatesresolvers.myresolver.acme.storage=/letsencrypt/acme.json"
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./letsencrypt:/letsencrypt
    networks:
      - edge-network

  # --- Orchestrator & HITL Layer ---
  n8n:
    image: docker.n8n.io/n8nio/n8n:latest
    container_name: n8n-orchestrator
    restart: unless-stopped
    environment:
      - N8N_BASIC_AUTH_ACTIVE=true
      - N8N_HOST=n8n.internal.domain
      - EXECUTIONS_MODE=queue
      - QUEUE_BULL_REDIS_HOST=redis
    depends_on:
      - redis
      - postgres
    volumes:
      - ./n8n_data:/home/node/.n8n
    networks:
      - internal-network
      - edge-network

  # --- Agent Runtime & Scanning Core ---
  security-agent-core:
    build:
      context: ./agent-core
      dockerfile: Dockerfile
    container_name: security-agent-core
    restart: unless-stopped
    environment:
      - POSTGRES_URL=postgresql://user:pass@postgres:5432/security_bot
      - LITELLM_ENDPOINT=http://litellm:4000
      - DOCKER_HOST=unix:///var/run/docker.sock
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./workspace:/app/workspace
    depends_on:
      - postgres
      - litellm
    networks:
      - internal-network

  # --- LLM Gateway Layer ---
  litellm:
    image: ghcr.io/berriai/litellm:main-latest
    container_name: litellm-proxy
    restart: unless-stopped
    environment:
      - DATABASE_URL=postgresql://user:pass@postgres:5432/litellm_db
    volumes:
      - ./litellm-config.yaml:/app/config.yaml
    command: ["--config", "/app/config.yaml", "--port", "4000"]
    networks:
      - internal-network

  # --- Data & Queue Storage Layer ---
  postgres:
    image: pgvector/pgvector:pg16
    container_name: postgres-db
    restart: unless-stopped
    environment:
      - POSTGRES_USER=user
      - POSTGRES_PASSWORD=pass
      - POSTGRES_DB=security_bot
    volumes:
      - ./pgdata:/var/lib/postgresql/data
    networks:
      - internal-network

  redis:
    image: redis:7-alpine
    container_name: redis-queue
    restart: unless-stopped
    volumes:
      - ./redisdata:/data
    networks:
      - internal-network

networks:
  edge-network:
    driver: bridge
  internal-network:
    driver: bridge
    internal: true
```

---

## 6. Protokol Keamanan & Isolasi (Security Guardrails)

Untuk mencegah risiko *prompt injection*, *privilege escalation*, atau perusakan host oleh kode pihak ketiga:

1. **Sandboxing Eksekusi Tanpa Internet**:
   Saat mengeksekusi test runner aplikasi target, container pengujian dijalankan dengan pembatasan mutlak:
   ```bash
   docker run --rm \
     --network none \
     --memory 1024m \
     --cpus 1.5 \
     --pids-limit 100 \
     --read-only \
     --tmpfs /tmp \
     -v /path/to/remediated/code:/app:rw \
     -w /app \
     node:20-alpine npm test
   ```
2. **Least Privilege GitHub Token**:
   Agent hanya diberikan personal access token (PAT) atau GitHub App token dengan izin terbatas:
   - `Contents: Read & Write` (hanya ke branch non-utama).
   - `Pull Requests: Read & Write`.
   - **Dilarang keras**: Memberikan akses `Admin`, `Delete Repository`, atau direct push ke branch `main`/`master`.
3. **Pemberian Quota & Fallback di LiteLLM**:
   - Membatasi konsumsi harian maksimal ($5/hari) untuk mencegah pembengkakan biaya akibat loop error tak terduga.
   - Jika kuota model cloud habis, traffic dialihkan secara otomatis ke model lokal Ollama (Qwen 2.5 Coder 14B).

---

## 7. Rencana Implementasi Bertahap (Roadmap)

### Fase 1: Scanner Baseline & Repositori Workspace (Estimasi: 3-5 Hari)
- [ ] Setup VPS dasar (Ubuntu 22.04/24.04, Docker, Docker Compose, Traefik).
- [ ] Buat container dasar yang berisi Trivy CLI, Semgrep CLI, Git, dan Python 3.11.
- [ ] Bangun skrip wrapper Python untuk mem-parsing format output JSON Trivy dan Semgrep menjadi model Pydantic yang terstandarisasi.

### Fase 2: Triage Cerdas & Gateway Model (Estimasi: 4-6 Hari)
- [ ] Deploy container LiteLLM Proxy dan konfigurasikan model tiering (Gemini Flash untuk triage, Claude Sonnet untuk patching).
- [ ] Implementasikan node LangGraph untuk analisis *reachability* (mengeliminasi dependency yang tidak pernah diimpor).
- [ ] Simpan riwayat temuan di PostgreSQL agar repositori tidak memindai ulang CVE yang sama berulang kali.

### Fase 3: Self-Correction Patching Loop & Sandbox (Estimasi: 5-7 Hari)
- [ ] Buat logic pembuatan prompt patching berbasis perbedaan signature dan rilis changelog dependensi.
- [ ] Implementasikan mekanisme sandboxing Docker ephemeral untuk menjalankan test suite secara otomatis.
- [ ] Buat reflection loop (evaluasi test failure stderr/stdout -> patch revision -> re-test) maksimal 3 siklus.

### Fase 4: Integrasi n8n & Human-in-the-Loop Bot (Estimasi: 3-4 Hari)
- [ ] Bangun workflow n8n untuk menerima alert terjadwal (Cron) dan mendelegasikan tugas ke FastAPI Agent Core.
- [ ] Rancang webhook interaktif ke bot Telegram/Slack yang menampilkan ringkasan CVE, visual diff, dan tombol persetujuan `[Approve]` / `[Reject]`.
- [ ] Implementasikan GitHub API integration untuk push branch dan otomatisasi pembukaan PR saat disetujui.

### Fase 5: Evaluasi & Monorepo Scaling (Estimasi: Berkelanjutan)
- [ ] Pantau metrik token dan latensi menggunakan Langfuse.
- [ ] Optimalkan aturan kustom Semgrep berdasarkan stack spesifik tim.
- [ ] Konfigurasi cron berkala multi-repo (misal: scan 5 repositori setiap jam 02:00 pagi).

---

## 8. Estimasi Kebutuhan Sumber Daya VPS

* **CPU**: Minimal 4 vCPU (Direkomendasikan: 8 vCPU jika menjalankan model lokal Ollama).
* **RAM**: 8 GB (Cloud API-only) s/d 16 GB (Jika menyertakan Qwen 2.5 Coder 14B via vLLM/Ollama).
* **Storage**: 100 GB NVMe SSD (untuk Docker image runtime multi-bahasa: Node, Python, Go, Rust).
* **OS**: Ubuntu 22.04 LTS / Debian 12.