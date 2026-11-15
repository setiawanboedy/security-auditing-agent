# 📖 Panduan Lengkap Langkah Pengujian (Testing Guide)
## Autonomous Security Auditing & Auto-Remediation Bot

Dokumen ini memandu langkah-langkah pengujian menyeluruh (Unit Test, Integrasi Docker, dan Simulasi End-to-End) untuk memvalidasi fungsi pemindaian, triage, perbaikan otomatis, verifikasi sandbox, dan pembuatan Pull Request.

---

## 📑 Daftar Isi
1. [Tahap 1: Pengujian Unit Test Cepat (Lokal)](file://#1-tahap-1-pengujian-unit-test-cepat-lokal)
2. [Tahap 2: Konfigurasi Environment (`.env`)](file://#2-tahap-2-konfigurasi-environment-env)
3. [Tahap 3: Menjalankan Stack via Docker Compose](file://#3-tahap-3-menjalankan-stack-via-docker-compose)
4. [Tahap 4: Konfigurasi dan Impor Workflow n8n](file://#4-tahap-4-konfigurasi-dan-impor-workflow-n8n)
5. [Tahap 5: Eksekusi Uji Coba End-to-End (E2E)](file://#5-tahap-5-eksekusi-uji-coba-end-to-end-e2e)
6. [Tahap 6: Checklist & Indikator Keberhasilan](file://#6-tahap-6-checklist--indikator-keberhasilan)

---

## 1. Tahap 1: Pengujian Unit Test Cepat (Lokal)

Pengujian ini memverifikasi seluruh komponen logika internal Python tanpa membutuhkan Docker atau koneksi API eksternal.

Jalankan perintah berikut di root repositori:
```bash
uv run --with pytest --with pytest-asyncio --with langgraph --with fastapi --with httpx pytest tests/
```

### Komponen yang Diuji:
* `test_semgrep_parser.py`: Memvalidasi filtering keparahan `HIGH`/`CRITICAL` dan ekstraksi kode SAST.
* `test_trivy_parser.py`: Memvalidasi parsing lockfile dependensi dan ekstraksi CVE SCA.
* `test_reachability.py`: Memvalidasi pendeteksian import kode sumber untuk menyingkirkan *dead dependencies*.
* `test_sandbox_runner.py`: Memvalidasi deteksi otomatis runner image Docker (`node`, `python`, `go`).
* `test_workflow_graph.py`: Memvalidasi kompilasi 7-node LangGraph dan logika *conditional routing*.
* `test_github_client.py`: Memvalidasi template deskripsi PR markdown transparan.
* `test_api.py`: Memvalidasi endpoint FastAPI (`/health`, `/scan/dispatch`, `/scan/status`, `/remediate/callback`).
* `test_e2e_simulation.py`: Memvalidasi alur lengkap dari scan hingga PR dengan mock sandbox & LLM.

**Target Hasil:** `22 passed` tanpa error.

---

## 2. Tahap 2: Konfigurasi Environment (`.env`)

Salin template konfigurasi:
```bash
cp .env.example .env
```

Buka `.env` dan lengkapi variabel berikut:
```ini
# --- LLM Gateway (LiteLLM) ---
# Minimal isi salah satu API Key berikut:
ANTHROPIC_API_KEY=sk-ant-api03-...     # Model perbaikan kode (Claude 3.5 Sonnet)
GEMINI_API_KEY=AIzaSy...               # Model fast-triage (Gemini 2.0 Flash)
OPENAI_API_KEY=sk-proj-...             # Alternatif / Backup

# --- GitHub Integration ---
# Wajib untuk membuat branch dan Pull Request otomatis
GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxx

# --- n8n Orchestrator ---
N8N_ENCRYPTION_KEY=supersecretkey123
N8N_BASIC_AUTH_USER=admin
N8N_BASIC_AUTH_PASSWORD=password123
```

---

## 3. Tahap 3: Menjalankan Stack via Docker Compose

### Opsi A: Menggunakan Script Otomatis WSL / Linux (Paling Cepat)
Jika menggunakan WSL atau Linux, Anda cukup menjalankan 1 perintah script launcher otomatis:
```bash
chmod +x run_wsl.sh
./run_wsl.sh
```
Script ini akan otomatis memverifikasi Docker, menyiapkan folder & permission, menjalankan `docker compose up -d --build`, memantau healthcheck, dan menampilkan link dashboard yang siap dibuka di browser Windows Anda.

### Opsi B: Menjalankan Manual
Jalankan seluruh service di server/VPS:
```bash
docker compose up -d --build
```

Periksa status container:
```bash
docker compose ps
```

Pastikan keenam service berstatus `Up` / `healthy`:
* `traefik`: Ingress reverse proxy (`:80`, `:443`)
* `n8n-orchestrator`: Workflow engine (`:5678`)
* `security-agent-core`: Reasoning engine FastAPI (`:8000`)
* `litellm-proxy`: AI Gateway & Router (`:4000`)
* `postgres-db`: State checkpoint & CVE tracking (`:5432`)
* `redis-queue`: Message broker antrean n8n (`:6379`)

Uji endpoint health:
```bash
curl http://localhost:8000/health
# Output yang diharapkan: {"status":"healthy","service":"security-agent-core","version":"0.1.0"}
```

---

## 4. Tahap 4: Konfigurasi dan Impor Workflow n8n

1. Buka antarmuka n8n di browser: `http://<ip-server>:5678`.
2. Selesaikan setup akun admin awal.
3. Klik menu **Workflows** ➔ **Import from File**.
4. Pilih file: [`n8n/workflows/security_audit_pipeline.json`](file:///d:/projekanaja/security-auditing/n8n/workflows/security_audit_pipeline.json).
5. Pada node **Send Telegram Approval Prompt**:
   * Masukkan Telegram Bot Token dan Chat ID target Anda.
   * *Catatan:* Jika menggunakan Slack, ganti node ini dengan node Slack Webhook.
6. Klik **Save** dan aktifkan toggle **Active**.

---

## 5. Tahap 5: Eksekusi Uji Coba End-to-End (E2E)

Picu pemindaian repositori target melalui API Agent Core:

```bash
curl -X POST http://localhost:8000/scan/dispatch \
  -H "Content-Type: application/json" \
  -d '{
    "repo_url": "https://github.com/akun-anda/sample-vulnerable-nextjs.git",
    "target_branch": "main"
  }'
```

Output respon:
```json
{
  "run_id": "run-a1b2c3d4",
  "status": "QUEUED",
  "repo_name": "sample-vulnerable-nextjs",
  "message": "Scan job run-a1b2c3d4 queued for execution."
}
```

Pantau progres scan:
```bash
curl http://localhost:8000/scan/status/run-a1b2c3d4
```

Lihat log container agent:
```bash
docker logs -f security-agent-core
```

---

## 6. Tahap 6: Checklist & Indikator Keberhasilan

| Tahap | Indikator Keberhasilan | Log Bukti |
| :--- | :--- | :--- |
| **1. SCA & SAST Scan** | Trivy mendeteksi CVE dependensi out-of-date, Semgrep mendeteksi celah injeksi kode. | `Trivy found X HIGH/CRITICAL vulnerabilities.` |
| **2. Reachability Triage** | Mengeliminasi dependensi yang tidak pernah di-import; mempertahankan yang aktif dipanggil. | `Triaged X vulns down to Y actionable reachable items.` |
| **3. Code Patching** | LiteLLM menghasilkan unified diff file yang direvisi dengan Rule of Least AST Mutation. | Unified diff tercetak di state `generated_diff`. |
| **4. Sandbox Verification** | Container runner Docker dijalankan terisolasi (`--network none`) dan test suite lulus. | `Sandbox test result: Passed=True, ExitCode=0` |
| **5. HITL Telegram Gate** | Pesan ringkasan CVE beserta diff dan tombol `[Approve]` terkirim ke Telegram. | Pesan Telegram masuk ke grup/chat. |
| **6. GitHub PR Delivery** | Saat `[Approve]` diklik, branch baru terbuat dan PR resmi terbuka di repositori GitHub. | `Successfully created Pull Request: https://github.com/.../pull/1` |
