# Langkah 5: Bank Soal Interview, Trade-Off Arsitektur & Kasus Debugging Nyata

Di sini terkumpul pertanyaan yang sering ditanyain saat technical interview lengkap sama poin jawaban dan cerita debugging beneran yang pernah terjadi di proyek ini.

---

## Bagian A: Pertanyaan System Design & Arsitektur

### 1. "Jelaskan alur end-to-end sistem auditor yang Anda buat dari awal sampai PR di-merge."
*(Lihat diagram alur lengkap di [`README.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/README.md) dan diagram 7 node di [`02-langgraph-pipeline-and-scanners.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/02-langgraph-pipeline-and-scanners.md).)*

**Kerangka Jawaban:**
1. **Trigger**: User mulai scan dari Dashboard (`/scan/dispatch`), scheduler (`/scan/scheduled/dispatch`), atau `/scan` di Telegram.
2. **Scan (Node 1)**: `clone_and_scan_node` narik commit terbaru (`git fetch` + `reset --hard`), lalu jalanin **Trivy** (SCA) & **Semgrep** (SAST) buat level `HIGH` dan `CRITICAL`.
3. **Triage (Node 2)**: `reachability_triage_node` buang library yang nggak pernah di-import (*dead code*), sisanya dicek AI.
4. **Patching (Node 3)**: `patch_generation_node` belokkan lockfile ke manifest, deduplikasi, batasi `max_bundled_vulns = 10`, panggil AI (`LiteLLM`/`AGY`) bikin patch minimal, lalu cek keamanannya lewat `_extract_and_validate_patch`.
5. **Sandbox & Reflection (Node 4 & 5)**: `DockerSandboxRunner` nyalin repo ke folder staging terisolasi (`.sandbox_staging/<uuid>`), install dependensi di Stage 1 pakai `--ignore-scripts`, lalu jalanin test/build offline (`--network none`) di Stage 2. Kalau gagal, `reflection_and_retry_node` muter balik bawa `stderr` (maks 3x).
6. **Approval & PR (Node 6 & 7)**: Default-nya (`auto_pr_approve_merge`), `pr_delivery_node` nge-push satu branch gabungan, buka PR di GitHub berisi tabel rincian & diff, terus kirim tombol `[APPROVE & MERGE]` / `[CLOSE PR]` ke Telegram.

---

### 2. "Apa *trade-off* terbesar waktu bikin auto-remediation agent, dan gimana cara ngatasinnya?"
**Poin Jawaban:**
- **Trade-off 1 — Akurasi vs Biaya & Kecepatan:**
  Kalau semua temuan mentah dikasih ke model AI besar, mahal dan lemot. Jadi kita saring dulu `HIGH`/`CRITICAL` aja, buang dead code pakai regex/AST lokal (`ReachabilityAnalyzer`), pakai model cepat (`triage-model`) untuk konfirmasi, baru pakai model kuat (`patch-model`) buat bikin patch (maks 10 per batch).
- **Trade-off 2 — Isolasi Jaringan Sandbox vs Kebutuhan Install Library:**
  Sandbox yang 100% offline sering mentok (`exit code 127: jest: not found`) karena hasil git clone nggak bawa `node_modules`. Tapi kalau test jalan dengan internet nyala terus, kode luar bisa nyolong data. Solusinya pakai **Two-Stage Isolated Sandbox**: Stage 1 buka jaringan sebentar khusus install library dengan `--ignore-scripts` di folder staging, Stage 2 putus internet total (`--network none`) pas kode & test dijalankan.
- **Trade-off 3 — Serba Otomatis vs Rasa Aman Developer:**
  Langsung auto-merge ke branch utama tanpa manusia itu berisiko (apalagi kalau ada *major upgrade* yang bikin *breaking change*). Jadi tetap pakai **Human-in-the-Loop** lewat PR GitHub + konfirmasi tombol Telegram.

---

## Bagian B: Pertanyaan Security, AppSec & Production DevOps

### 3. "Gimana kalau AI ngasih patch ngaco — misalnya malah ngehapus seluruh isi file?"
**Poin Jawaban (3 Lapisan Pengaman):**
1. **Prompt Guardrail**: Sistem prompt mewajibkan *Rule of Least AST Mutation* (ubah baris seperlunya saja).
2. **Structural Guard (`_extract_and_validate_patch`)**: Sebelum nulis ke disk, sistem otomatis nolak kalau hasilnya kosong atau baris file kepotong drastis dibanding aslinya.
3. **Sandbox + Human Gate**: Kode hasil patch dites dulu di container terisolasi (CPU, RAM, PID dibatasi, tanpa internet di Stage 2), dan baru boleh masuk `main` setelah manusia klik approve.

### 4. "Gimana cara cegah package manager di Stage 1 ngejalanin script berbahaya (`postinstall`) dari library luar?"
**Poin Jawaban:**
Secara default `sandbox_ignore_install_scripts=True`, jadi Stage 1 selalu nambahin `--ignore-scripts` (npm) dan `--no-scripts --no-plugins` (composer), jalan di direktori staging sementara dengan batasan RAM, CPU, dan timeout (`180s`).

### 5. "Gimana mastiin `node_modules` atau `.venv` nggak ikut ke-commit ke PR, dan file sensitif host nggak kebaca sandbox?"
**Poin Jawaban:**
`DockerSandboxRunner` nggak pernah ngejalanin `npm install` / `pip install` di dalam folder `work_dir` repo target. Semuanya disalin (tanpa `.git`) ke folder sementara di named volume terisolasi (`/sandbox_staging/run-<id>` lewat `secbot_sandbox_staging`) yang langsung dihapus di blok `finally`. Container sandbox juga hanya me-mount volume staging tersebut (`--cap-drop=ALL` dan `--security-opt=no-new-privileges:true`) tanpa mewarisi `.env` atau `docker.sock` milik container agent, dan `git add -A` di `pr_delivery_node` cuma nge-stage perubahan patch-nya doang.

### 6. "Gimana ngamanin port Docker dan dashboard/terminal di VPS produksi?"
**Poin Jawaban:**
Di Ubuntu/Debian, Docker memodifikasi `iptables` langsung sehingga `ports: "8000:8000"` tetap kebuka ke internet walaupun UFW nyala. Karena itu di stack produksi [`docker-compose.prod.yml`](file:///d:/projekanaja/security-auditing/docker-compose.prod.yml), semua port lokal (`8000`, `5678`, `11434`) langsung diikat ke `127.0.0.1` dan akses publik hanya lewat **Cloudflare Tunnel (`cloudflared-tunnel`)** di network `universal` (atau jika memakai mode Traefik di [`deploy.sh`](file:///d:/projekanaja/security-auditing/deploy.sh), lewat `docker-compose.prod.override.yml`). Selain itu, Dashboard, API, dan Web Terminal (`/ws/terminal`) dikunci dengan `DASHBOARD_AUTH_TOKEN` ([`auth.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/auth.py)), webhook dilindungi `N8N_CALLBACK_SECRET` / `TELEGRAM_WEBHOOK_SECRET`, Web Terminal dimatikan by default di produksi (`ENABLE_WEB_TERMINAL=false`), [`deploy-prod.sh`](file:///d:/projekanaja/security-auditing/deploy-prod.sh) otomatis membuat secret acak `.env` (izin `600`), dan OAuth GitHub menggunakan state cookie CSRF serta grant revocation saat logout.

---

## Bagian C: Cerita Debugging Nyata (Nilai Plus Besar di Interview)

Kalau ditanya: *"Ceritain bug paling tricky yang pernah kamu debug di sistem ini"*, tiga kasus nyata ini kuat banget buat diceritain:

### Kasus 1: Notifikasi Telegram Hilang Tanpa Pesan Error (`ConnectTimeout` Kosong)
- **Kejadiannya**: Scan selesai dan PR kebentuk di GitHub, tapi notif Telegram nggak masuk sama sekali. Di log container cuma muncul `[TelegramBot] sendMessage exception: ` dan kosong setelahnya.
- **Akar Masalah**:
  1. `httpx.ConnectTimeout` pas handshake TLS ke `api.telegram.org` dari jaringan Docker/WSL2 menghasilkan `str(e)` kosong, jadi log-nya nggak nunjukkin error aslinya.
  2. `send_message` cuma coba 1x (`timeout=10s`, tanpa retry) dan sharing `self._http_client` yang sama dengan loop long-polling `getUpdates`.
  3. `pr_delivery_node` belum ngeluarin status sukses/gagal kirim Telegram ke `step_logger`.
- **Solusinya**: Kasih `httpx.AsyncClient(timeout=20.0)` terpisah per pemanggilan `send_message`, pasang retry `3` kali pakai exponential backoff (`1s`, `2s`), bedain HTTP `429 retry_after` vs `4xx` langsung stop, cetak log `{type(e).__name__}: {e!r}`, dan tulis statusnya ke `step_logger`.

### Kasus 2: Sandbox Exit Code 127 (`sh: jest: not found`)
- **Kejadiannya**: Pipeline gagal terus di sandbox untuk repo Node.js dan muter di reflection loop sampai retry habis, padahal patch `package.json`-nya sudah bener.
- **Akar Masalah**: Hasil `git clone` nggak punya `node_modules`, sementara container sandbox jalan `--network none` dan manggil `npm test` (`jest`). Lalu waktu upgrade ke Stage 1 install, error `npm error 404 Not Found` ternyata mengandung kata `"not found"` yang hampir kebaca sama kayak `"jest: not found"`.
- **Solusinya**: Awalnya bikin bypass aman buat missing runner (`exit_code == 127`), lalu ditingkatkan jadi **Two-Stage Isolated Sandbox** biar dependensi terinstall dulu di Stage 1, sambil membedakan pengecekan `stage_failed == "stage1_install"` supaya error `404 Not Found` (versi invalid dari AI) tetap dipaksa masuk reflection loop, nggak ikut di-bypass.

### Kasus 3: Puluhan CVE Bikin Puluhan PR dan Konflik Git
- **Kejadiannya**: Repo yang punya banyak CVE bikin agent nge-push satu branch dan PR terpisah per CVE di file `package.json` yang sama, jadinya API GitHub penuh dan PR-nya bentrok satu sama lain.
- **Solusinya**: Diubah ke **Bundled Remediation**: remap lockfile ke manifest, deduplikasi, edit bertumpuk (*stacked edits*) di file target yang sama (maks `10` per batch), lalu kirim satu PR gabungan berisi tabel daftar semua isu yang beres.

### Kasus 4: VPS 1 vCPU / 2 GB RAM Mentok CPU 100% & Sandbox Exit Code 125
- **Kejadiannya**: Saat deploy pertama di VPS 1 vCPU / 2 GB RAM, CPU mentok 100%, lalu saat sandbox jalan muncul `docker: Error response from daemon: range of CPUs is from 0.01 to 1.00, as there are only 1 CPUs available` (exit code `125`).
- **Akar Masalah**:
  1. `litellm` dan `n8n` ikut nyala paralel bareng `postgres`, `redis`, dan `security-agent-core`, memicu OOM/swap thrashing pada RAM 2 GB — padahal `LLM_PROVIDER=agy` nggak pakai `litellm` dan bot Telegram sudah built-in di `agent-core`.
  2. Nilai `SANDBOX_CPU_LIMIT=1.5` di `.env` melebihi 1 CPU yang tersedia di VPS sehingga `docker run --cpus=1.5` ditolak daemon.
- **Solusinya**:
  1. Memindahkan `litellm` & `n8n` ke profile opsional di `docker-compose.prod.yml` dengan limit `mem_limit`/`cpus`, serta memindahkan fungsi cron ke built-in `CronScheduler` di `agent-core`.
  2. Menambahkan `_effective_cpu_limit()` di `DockerSandboxRunner` untuk otomatis meng-clamp `--cpus` ke `os.cpu_count()` host.

---

## Peta Cepat Semua Dokumen & Grafik

| Topik / Grafik | Lokasi File |
| :--- | :--- |
| Selayang Pandang Pemula, Glosarium, Tur UI & Peta Folder | [`00-selayang-pandang-pemula.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/00-selayang-pandang-pemula.md) |
| End-to-End Sequence Diagram & Ringkasan 30 Detik | [`README.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/README.md) |
| Topologi Produksi GHCR/Cloudflare, Skema DooD (`secbot_sandbox_staging`), ERD Database & `deploy-prod.sh` | [`01-architecture-and-infrastructure.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/01-architecture-and-infrastructure.md) |
| State Machine LangGraph (7 Node) & Flowchart `ReachabilityAnalyzer` | [`02-langgraph-pipeline-and-scanners.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/02-langgraph-pipeline-and-scanners.md) |
| Routing Failover LiteLLM, Alur `patch_generation_node` & Two-Stage Sandbox | [`03-llm-patching-and-two-stage-sandbox.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/03-llm-patching-and-two-stage-sandbox.md) |
| Sequence Diagram Dua Mode HITL, Arsitektur Dual-Client Telegram, GitHub Logout & Built-in Cron | [`04-hitl-github-pr-and-telegram.md`](file:///d:/projekanaja/security-auditing/docs/study-guide/04-hitl-github-pr-and-telegram.md) |
