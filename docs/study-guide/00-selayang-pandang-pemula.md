# Langkah 0: Selayang Pandang Aplikasi & Kamus Pemula

Bagian ini dibuat buat kamu yang baru pegang proyek ini supaya paham dulu: **aplikasi ini ngapain aja, istilah-istilah asingnya apa artinya, fungsi tiap layarnya apa, dan gimana alur kerjanya dari awal sampai beres.**

---

## 1. Masalah Apa yang Diselesaikan Aplikasi Ini?

Waktu bikin aplikasi web atau backend (Node.js, Python, PHP/Laravel, Go), biasanya kita pasang puluhan sampai ratusan library luar plus nulis ribuan baris kode sendiri. Nah, ada dua masalah yang bikin tim developer pusing:

1. **Banyak banget alert keamanan, tapi dicek satu-satu itu capek**: Scanner biasa sering ngeluarin ratusan laporan bug/CVE. Padahal sebagian besar ada di library numpang yang bahkan nggak pernah dipanggil sama kode aplikasi kita. Developer jadi kewalahan (*alert fatigue*).
2. **AI nggak boleh asal ubah kode ke branch utama**: Kalau bot AI langsung edit kode lalu masuk ke `main` tanpa dites, aplikasi produksi bisa langsung crash. Patch tetap harus diuji di tempat terisolasi dan di-review manusia dulu.

**Jadi aplikasi ini ngapain?**
Dia bertindak sebagai **Robot Auditor Keamanan Otomatis**: bukan cuma *nyari* celah keamanan, tapi juga *nyaring* mana yang beneran kepakai, *minta AI bikinin perbaikannya*, *ngetes di Docker yang terkunci*, lalu *bikin Pull Request (PR) di GitHub* supaya kita tinggal review dan klik setuju lewat Telegram.

---

## 2. Analogi Gampang: Cara Kerja Seperti Bengkel Terstandar

```mermaid
flowchart LR
    Repo["1. Repo GitHub Target"] --> Scan["2. Pemeriksa (Trivy + Semgrep)"]
    Scan --> Filter["3. Penyaring Cerdas (Reachability Triage)"]
    Filter --> Fix["4. Teknisi AI (LLM Patcher)"]
    Fix --> Test["5. Ruang Uji Isolasi (Docker Sandbox)"]
    Test -->|"Gagal Test"| Fix
    Test -->|"Lolos Test"| PR["6. Ajukan Pull Request (GitHub)"]
    PR --> Approve["7. Persetujuan Komandan (Telegram HITL)"]
```

Kalau diibaratkan tim bengkel:
1. **Tim Pemeriksa (`Trivy` & `Semgrep`)**: Ngecek dua sisi — "ada library luar yang versinya bolong nggak?" dan "ada kode buatan kita sendiri yang rawan dibobol hacker nggak?".
2. **Penyaring (`Reachability Triage`)**: Ngecek beneran library yang bolong itu kepakai di kode apa cuma nganggur di gudang (*dead code*). Kalau nganggur, skip aja biar nggak buang waktu & token AI.
3. **Teknisi AI (`LLM`)**: Bikin patch kode seminimal mungkin atau naikin versi library ke versi yang sudah aman.
4. **Ruang Uji Kedap Udara (`Docker Sandbox`)**: Menjalankan unit test atau build aplikasi di container tertutup tanpa akses internet (`--network none`) buat buktiin perbaikan nggak bikin fitur lain rusak. Kalau test gagal, AI baca pesan error-nya lalu benerin ulang (*Reflection Loop*).
5. **Kurir Pengajuan (`GitHub Pull Request`)**: Mengemas semua perbaikan ke satu PR rapi di GitHub (bukan spam 20 PR terpisah).
6. **Izin Komandan (`Telegram HITL`)**: Ngabarin hasil ke Telegram lengkap dengan tombol **Approve & Merge** atau **Close PR**.

---

## 3. Kamus Istilah Penting (Biar Nggak Bingung Baca Kodenya)

### A. Istilah Keamanan (Security)
- **Vulnerability (Kerentanan)**: Celah/kelemahan pada kode atau library yang bisa dimanfaatin hacker (misal curi data, bypass login, atau eksekusi perintah liar).
- **CVE (*Common Vulnerabilities and Exposures*)**: Nomor KTP standar internasional untuk celah keamanan tertentu yang sudah tercatat resmi, contoh: `CVE-2024-21538`.
- **Severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)**: Level bahayanya celah. Di sistem ini, kita cuma fokus beresin **`CRITICAL`** dan **`HIGH`** biar prioritasnya jelas.
- **SCA (*Software Composition Analysis*) — pakai `Trivy`**: Scan yang ngecek **library pihak ketiga** (yang ada di `package.json`, `requirements.txt`, `composer.json`, `go.mod`, atau lockfile-nya).
- **SAST (*Static Application Security Testing*) — pakai `Semgrep`**: Scan yang membaca **kode buatan kita sendiri** baris demi baris (tanpa menjalankan app) untuk nyari pola bahaya seperti SQL Injection, XSS, atau password yang tertulis langsung di kode.
- **Reachability Triage & Dead Code**: Pengecekan apakah library yang punya CVE itu beneran di-`import` dan dipakai di kode kita. Kalau cuma nongkrong di lockfile tapi nggak pernah dipanggil, namanya *unreachable / dead code*.

### B. Istilah Paket & Git
- **Manifest (`package.json`, `composer.json`, `requirements.txt`)**: Daftar library utama yang memang kita tulis manual beserta versi yang dimau.
- **Lockfile (`package-lock.json`, `yarn.lock`, `composer.lock`)**: File otomatis buatan sistem untuk mengunci versi detail + kode hash tiap library turunan. Karena gampang rusak kalau diedit AI, sistem otomatis membelokkan target lockfile ke file **manifest** (`_resolve_target_file`).
- **Branch & Pull Request (PR)**: *Branch* itu cabang kerja terpisah supaya branch utama (`main`) aman. *Pull Request* adalah pengajuan penggabungan perubahan ke `main` biar bisa direview dulu.
- **Bundled PR**: Menggabungkan beberapa perbaikan sekaligus (default maksimal 10 isu per run) ke dalam **satu PR** aja, biar reviewer nggak pusing lihat puluhan PR.
- **Squash Merge**: Menggabungkan semua commit di branch PR jadi satu commit bersih waktu di-merge ke `main`.

### C. Istilah AI, Alur & Infrastruktur
- **LLM (*Large Language Model*)**: AI pemroses teks & kode (seperti Claude, Gemini, GPT, atau Qwen lokal) yang dipakai buat ngecek konteks dan nulis patch.
- **LiteLLM Proxy**: "Adaptor universal" yang nyambungin aplikasi kita ke banyak provider AI lewat satu pintu API standar, plus bisa otomatis pindah ke AI cadangan kalau AI utama lagi error/limit.
- **AGY (`AgyClient`)**: Jalur alternatif engine AI yang pakai sesi login Antigravity (OAuth) lewat SDK/CLI, jadi nggak perlu isi API key satu-satu di `.env`.
- **LangGraph**: Library yang ngatur alur kerja bot seperti peta alur (*state machine*): bisa bercabang sesuai kondisi (misal stop kalau repo bersih) dan bisa muter balik (*looping*) kalau test gagal.
- **Reflection Loop**: Mekanisme "coba lagi sambil belajar dari error": waktu patch AI gagal di test, error `stderr`-nya dikasih balik ke AI supaya AI memperbaiki patch-nya (maksimal `3` kali).
- **Docker Container & Sandbox**: "Komputer mini" terpisah untuk ngetes kode dengan aman, jadi kalaupun kode yang dites bermasalah, server utama tetap aman.
- **DooD (*Docker-outside-of-Docker*)**: Trik supaya container utama (`security-agent-core`) bisa nyuruh Docker di server host menyalakan container sandbox di sebelahnya lewat `/var/run/docker.sock`.
- **Two-Stage Sandbox**: Tes 2 tahap — **Stage 1** install library di folder salinan sementara (`.sandbox_staging`), lalu **Stage 2** putus internet container (`--network none`) dan jalankan test/build.
- **HITL (*Human-in-the-Loop*)**: Prinsip bahwa keputusan krusial (seperti buka/merge PR ke produksi) tetap harus lewat klik persetujuan manusia.

---

## 4. Tur Tampilan & Fungsi Menu Aplikasi

Ada tiga cara buat pakai dan pantau aplikasi ini:

### A. Web Control Panel & Dashboard (`/` atau `/dashboard`)
Kode tampilannya ada di [`dashboard.html`](file:///d:/projekanaja/security-auditing/agent-core/src/templates/dashboard.html) dan backend-nya di [`dashboard.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/dashboard.py):

| Menu / Panel di UI | Gunanya Buat Apa? | Endpoint Backend |
| :--- | :--- | :--- |
| **GitHub Connection** | Hubungin akun GitHub (OAuth dengan `prompt=select_account` atau Token) dan Logout bersih (cabut grant OAuth) biar bisa ganti akun. | `/api/github/status`, `/api/github/repos`, `/api/github/logout` |
| **AI Reasoning Engine** | Cek AI nyambung atau nggak (`AGY` / `LiteLLM`), dan tempat login OAuth kalau pakai `AGY`. | `/api/agy/status`, `/api/agy/auth/start`, `/api/agy/auth/submit` |
| **Tab Single Scan** | Pilih/masukin 1 repo + nama branch yang mau langsung di-audit saat itu juga. | `POST /scan/dispatch` |
| **Tab Scheduled Multi-Repo** | Atur jadwal cron otomatis langsung di app (tanpa `n8n`), centang repo terjadwal, lalu bisa dipicu barengan. | `GET/POST /api/schedule/config`, `GET/POST /api/schedule/repos`, `POST /scan/scheduled/dispatch` |
| **Live Pipeline View** | Tampilan langkah per langkah mirip GitHub Actions (`queued`, `in_progress`, `completed`, `failed`, `skipped`), lengkap sama live terminal logs dan tombol **Stop**. | `GET /api/scan/recent`, `POST /api/scan/{run_id}/stop` |

### B. Interactive Web Terminal (`/terminal`)
Bisa dibuka lewat `/terminal` (pakai WebSocket `/ws/terminal` di [`terminal.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/terminal.py)) buat buka terminal langsung dari browser di lingkungan terbatas (*jailed shell*), praktis untuk cek cepat atau login CLI.

### C. Perintah & Tombol di Telegram ([`telegram_bot.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/telegram_bot.py))
- `/scan`: Munculin tombol pilih repo, atau langsung ketik `/scan <nama_repo> [branch]`, atau `/scan scheduled` untuk jalanin semua repo terjadwal.
- `/status`: Liat status audit terbaru (`RUNNING`, `PR_CREATED`, `PR_MERGED`, `COMPLETED`, `FAILED`, `STOPPED`).
- `/stop [run_id]`: Berhentiin audit yang lagi jalan.
- **Tombol pada Notifikasi PR**:
  - `[APPROVE & MERGE]`: Langsung merge PR di GitHub (squash merge).
  - `[TINJAU PR]`: Buka link PR di GitHub buat lihat diff kodenya.
  - `[CLOSE PR]`: Tolak dan tutup PR.

---

## 5. Contoh Kasus Nyata: Perjalanan 1 Bug Sampai Di-Merge

Misal ada repo web Node.js bernama `toko-online`. Di `package-lock.json` ada library `tar` versi `6.1.11` yang kena CVE level `HIGH`. Begini alurnya dari awal sampai akhir:

1. **Mulai**: Kamu ketik `/scan toko-online` di Telegram (atau klik jalanin di Dashboard).
2. **Scan (Node 1)**: Bot tarik kode terbaru dari GitHub, lalu jalanin **Trivy** dan **Semgrep**. Trivy nemu `tar@6.1.11` bermasalah.
3. **Penyaringan (Node 2)**: `ReachabilityAnalyzer` ngecek file kode di repo. Ternyata `tar` beneran di-`import` di fitur upload file, dan AI mengiyakan. Statusnya jadi **Actionable**. (Library lain yang punya CVE tapi nggak pernah di-`import` otomatis diskip.)
4. **Bikin Patch (Node 3)**: Node 3 belokkan target dari `package-lock.json` ke `package.json`, lalu nyuruh AI naikin versi `tar` ke versi aman sesuai saran Trivy. Penjaga kode memastikan AI nggak hapus baris lain sembarangan.
5. **Uji di Docker Sandbox (Node 4 & 5)**:
   - Kode hasil patch disalin dulu ke folder sementara `/app/workspace/.sandbox_staging/<uuid>`, jadi folder repo asli nggak kotor.
   - **Stage 1**: Container `node:20-alpine` install dependensi baru pakai `npm install --package-lock=false --ignore-scripts`.
   - **Stage 2**: Container baru tanpa internet (`--network none`) ngejalanin `npm test` (atau `npm run build` / `tsc --noEmit` kalau repo belum punya unit test). Kalau gagal gara-gara salah versi, **Reflection Loop** ngirim error ke AI buat dibenerin ulang (maks 3x).
6. **Kirim PR & Merge (Node 6 & 7)**:
   - Folder sementara `.sandbox_staging` langsung dihapus, jadi `node_modules` nggak bakal ikut ke-commit ke Git.
   - Bot bikin branch `fix/...`, commit perubahan `package.json`, push ke GitHub, dan buka Pull Request lengkap sama tabel rincian + log hasil tes.
   - Bot kirim notif ke Telegram beserta tombol `[APPROVE & MERGE]`. Begitu kamu klik, PR ke-merge ke branch utama dan status di PostgreSQL berubah jadi `PR_MERGED`.

---

## 6. Peta Folder Repo (Biar Nggak Nyasar)

```text
security-auditing/
|-- .github/workflows/
|   `-- docker-build.yml       # Build & push image security-auditing-agent-core ke GHCR
|-- deploy-prod.sh             # Script deploy & update produksi idempotent (pull GHCR + Cloudflare Tunnel)
|-- deploy.sh                  # Script deploy lokal/Traefik (mendukung flag --prod)
|-- docker-compose.prod.yml    # Stack produksi (GHCR image, network universal, profile opsional n8n/litellm/ollama)
|-- docker-compose.yml         # Stack lokal / Traefik (build dari source)
|-- litellm-config.yaml        # Setting model AI utama & cadangan (fallback) LiteLLM
|-- agent-core/
|   |-- Dockerfile             # Resep build container security-agent-core (Python 3.11, Trivy v0.76.2, Semgrep, Docker CLI, agy)
|   |-- .dockerignore          # Kecualikan cache/venv/.env dari Docker build context
|   `-- src/
|       |-- config.py          # Tempat baca semua pengaturan dari .env
|       |-- api/               # Web server FastAPI, Auth Guard, Dashboard, Terminal, & Telegram Bot
|       |-- scheduler/         # Built-in CronScheduler (cron.py) tanpa butuh container n8n
|       |-- graph/             # Peta alur LangGraph (workflow.py), isi langkah-langkah (nodes.py), & StepLogger
|       |-- scanners/          # Pembungkus CLI Trivy (SCA) & Semgrep (SAST) plus pembaca JSON-nya
|       |-- triage/            # Logika penyaring reachability (cek import kode & namespace)
|       |-- llm/               # Penghubung ke AI (LiteLLMClient dan AgyClient)
|       |-- sandbox/           # DockerSandboxRunner (Two-Stage install & offline verify via DooD)
|       |-- vcs/               # GitHubClient (bikin, format isi, merge, & tutup PR lewat GitHub API)
|       |-- db/                # Koneksi PostgreSQL & struktur tabel (schema.sql, schedule_db, pipeline_db, auth_db)
|       |-- schemas/           # Bentuk data Pydantic (SecurityAgentState & VulnerabilityItem)
|       `-- templates/         # Tampilan HTML (dashboard.html, terminal.html)
|-- tests/                     # Kumpulan unit test & integrasi pytest
`-- docs/
    `-- study-guide/           # Panduan belajar bertahap (Langkah 0 s/d Langkah 5)
```

---

## Lanjut Belajar ke Tahap Berikutnya

Kalau gambaran besar dan istilah-istilah di atas sudah nempel, silakan lanjut baca berurutan:
1. [`01-architecture-and-infrastructure.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/01-architecture-and-infrastructure.md) — Susunan Docker, cara kerja DooD, diagram tabel database, dan `deploy.sh`.
2. [`02-langgraph-pipeline-and-scanners.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/02-langgraph-pipeline-and-scanners.md) — Cara kerja state machine LangGraph, Trivy/Semgrep, dan triage.
3. [`03-llm-patching-and-two-stage-sandbox.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/03-llm-patching-and-two-stage-sandbox.md) — Cara AI bikin patch, Two-Stage Sandbox, dan Reflection Loop.
4. [`04-hitl-github-pr-and-telegram.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/04-hitl-github-pr-and-telegram.md) — Bundled PR, dua mode HITL, dan Telegram Bot.
5. [`05-interview-qa-and-tradeoffs.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/05-interview-qa-and-tradeoffs.md) — Latihan tanya-jawab interview & studi kasus debugging nyata.
