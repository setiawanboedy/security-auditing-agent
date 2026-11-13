# Langkah 5: Bank Soal Interview, Trade-Off Arsitektur & Studi Kasus Debugging

Dokumen ini merangkum pertanyaan kritis yang sering muncul dalam technical interview beserta kerangka jawaban berbasis fakta implementasi di repository ini.

---

## Bagian A: Pertanyaan System Design & Arsitektur

### 1. "Jelaskan alur end-to-end sistem auditor yang Anda bangun dari trigger sampai PR di-merge."
**Poin Jawaban Terstruktur:**
1. **Trigger**: User memicu scan lewat Dashboard UI (`/scan/dispatch`), scheduler multi-repo (`/scan/scheduled/dispatch`), atau perintah Telegram `/scan`.
2. **Scan (Node 1)**: `clone_and_scan_node` melakukan `git fetch` + `reset --hard` ke commit terbaru lalu menjalankan **Trivy** (SCA) dan **Semgrep** (SAST), mengambil severity `HIGH` dan `CRITICAL`.
3. **Triage (Node 2)**: `reachability_triage_node` menyaring temuan SCA agar dependensi yang tidak pernah di-import di codebase dibuang (*dead code suppression*), lalu diverifikasi oleh LLM.
4. **Patching (Node 3)**: `patch_generation_node` me-remap lockfile ke manifest, mendeduplikasi dan membatasi batch (`max_bundled_vulns = 10`), memanggil LLM (`LiteLLM` atau `AGY`) untuk menghasilkan patch minimal, dan memvalidasi hasilnya dengan `_extract_and_validate_patch`.
5. **Verifikasi Sandbox & Reflection (Node 4 & 5)**: `DockerSandboxRunner` menyalin workspace ke direktori staging terisolasi (`.sandbox_staging/<uuid>`), menginstall dependensi pada Stage 1 dengan `--ignore-scripts`, lalu menjalankan unit test/build/lint secara offline (`--network none`) pada Stage 2. Jika gagal, `reflection_and_retry_node` mengulang patch dengan `stderr` (maks 3 kali).
6. **Approval & Delivery (Node 6 & 7)**: Secara default (`auto_pr_approve_merge`), `pr_delivery_node` mendorong satu branch batch dan membuka GitHub PR beserta tabel rincian diff dan hasil sandbox, lalu mengirim tombol `[APPROVE & MERGE]` / `[CLOSE PR]` ke Telegram.

---

### 2. "Apa *trade-off* terbesar saat membuat auto-remediation agent dan bagaimana Anda mengatasinya?"
**Poin Jawaban:**
- **Trade-off 1 — Akurasi vs Biaya & Kecepatan:**
  Memakai model besar untuk menyaring ratusan temuan mentah terlalu mahal dan lambat. Solusinya: filter `HIGH`/`CRITICAL` di scanner, buang dead dependency secara statis lewat AST/regex import check dulu (`ReachabilityAnalyzer`), pakai model cepat (`triage-model`) untuk konfirmasi, dan pakai model lebih kuat (`patch-model`) hanya untuk temuan actionable (maks 10 per PR).
- **Trade-off 2 — Isolasi Jaringan Sandbox vs Kebutuhan Install Dependensi:**
  Sandbox murni `--network none` sering gagal (`exit code 127: jest: not found`) atau terpaksa di-skip karena repo Git tidak meng-commit `node_modules`/`vendor`. Mengaktifkan jaringan selama test juga berisiko eksfiltrasi. Solusinya: **Two-Stage Isolated Sandbox** — jaringan diizinkan singkat khusus Stage 1 install dengan `--ignore-scripts` pada staging copy, lalu jaringan diputus total (`--network none`) saat Stage 2 menjalankan kode dan test.
- **Trade-off 3 — Otomatisasi Penuh vs Kepercayaan Engineer:**
  Auto-merge tanpa pengawasan berisiko merusak produksi (terutama bila *major dependency upgrade* memicu *breaking change*). Solusinya: wajib melalui **Human-in-the-Loop** lewat GitHub PR + persetujuan Telegram sebelum merge.

---

## Bagian B: Pertanyaan Security & AppSec Engineering

### 3. "Bagaimana jika LLM menghasilkan patch berbahaya — misalnya menghapus seluruh isi file atau menyisipkan kode rusak?"
**Poin Jawaban (Defense in Depth 3 Lapisan):**
1. **Prompt Guardrail**: Sistem prompt memaksa *Rule of Least AST Mutation* (hanya ubah baris terkait kerentanan).
2. **Structural Guard (`_extract_and_validate_patch`)**: Sebelum menulis ke disk, sistem menolak jika hasil patch menjadi kosong atau kehilangan hampir seluruh baris file aslinya.
3. **Sandbox + Human Gate**: Kode hasil patch dijalankan di container terisolasi (CPU, RAM, PID terbatas, tanpa jaringan di Stage 2), dan tetap membutuhkan klik approval manusia sebelum PR di-merge ke branch utama.

### 4. "Bagaimana mencegah package manager di Stage 1 mengeksekusi script berbahaya (`postinstall`) dari dependency pihak ketiga?"
**Poin Jawaban:**
Stage 1 mengaktifkan flag `sandbox_ignore_install_scripts=True` secara default sehingga `npm install` selalu membawa `--ignore-scripts` dan `composer update` membawa `--no-scripts --no-plugins`, serta berjalan dalam direktori staging non-permanen dengan batas CPU, RAM, dan timeout (`180s`).

### 5. "Bagaimana mencegah `node_modules` atau `.venv` ikut ter-commit ke Pull Request setelah verifikasi sandbox?"
**Poin Jawaban:**
`DockerSandboxRunner` tidak pernah menginstall dependensi di dalam `work_dir` repo target. Seluruh proses Stage 1 dan Stage 2 berjalan pada salinan sementara di `/app/workspace/.sandbox_staging/<uuid>` (tanpa `.git`) yang langsung dihapus di blok `finally`, sehingga `git add -A` di `pr_delivery_node` hanya meng-commit perubahan kode/manifest hasil patch.

---

## Bagian C: Studi Kasus Troubleshooting Nyata (Untuk Menunjukkan Pengalaman Praktis)

Jika interviewer bertanya: *"Ceritakan bug atau insiden tersulit yang pernah Anda debug dan perbaiki di sistem ini"*, Anda memiliki tiga studi kasus nyata dari sejarah implementasi sistem ini:

### Kasus 1: Silent Failure Telegram (`ConnectTimeout` Tanpa Pesan Error)
- **Gejala**: Pipeline selesai dan PR berhasil terbuat di GitHub, namun notifikasi Telegram tidak pernah masuk. Log container hanya mencetak `[TelegramBot] sendMessage exception: ` tanpa detail error.
- **Root Cause**:
  1. `httpx.ConnectTimeout` saat TLS handshake ke `api.telegram.org` dari dalam jaringan Docker/WSL2 memiliki `str(e)` berupa string kosong, sehingga log tidak informatif.
  2. `send_message` memakai satu percobaan (`timeout=10s`, tanpa retry) dan berbagi `self._http_client` dengan loop long-polling `getUpdates`.
  3. `pr_delivery_node` tidak mencatat status hasil kirim Telegram ke `step_logger`.
- **Perbaikan**: Mengisolasi `httpx.AsyncClient(timeout=20.0)` per pemanggilan `send_message`, menambahkan retry `3` kali dengan exponential backoff (`1s`, `2s`), menangani `429 retry_after` vs abort cepat pada `4xx`, mencatat `{type(e).__name__}: {e!r}`, dan mempublikasikan status pengiriman ke `step_logger`.

### Kasus 2: Sandbox Exit Code 127 (`sh: jest: not found`)
- **Gejala**: Pipeline gagal memverifikasi repo Node.js dan berputar di reflection loop hingga kehabisan retry meski patch `package.json` sudah benar.
- **Root Cause**: Hasil `git clone` tidak menyertakan folder `node_modules`, sementara container sandbox berjalan `--network none` dan memanggil `npm test` (yang memanggil `jest`). Selain itu, di Stage 1 error registry `npm error 404 Not Found` mengandung kata `"not found"` yang mirip dengan `"jest: not found"`.
- **Perbaikan**: Tahap awal menambahkan bypass aman untuk missing runner (`exit_code == 127`), lalu ditingkatkan menjadi **Two-Stage Isolated Sandbox** agar dependensi terinstall di Stage 1 terlebih dahulu, dengan memisahkan pengecekan `stage_failed == "stage1_install"` supaya error `404 Not Found` (versi invalid hasil halusinasi LLM) tetap masuk reflection loop dan tidak ikut di-bypass.

### Kasus 3: Puluhan CVE Memicu Puluhan Branch & Konflik PR
- **Gejala**: Repo dengan banyak kerentanan memicu PR satu per satu untuk setiap CVE pada file `package.json` yang sama, menyebabkan overhead GitHub API dan konflik antar-PR.
- **Perbaikan**: Mengubah `patch_generation_node` dan `pr_delivery_node` menjadi **Bundled Remediation**: melakukan *lockfile remapping*, deduplikasi, stacked in-place patching pada file target yang sama (dibatasi `max_bundled_vulns=10`), lalu mengirim satu branch & PR ringkas berisi tabel seluruh kerentanan yang diperbaiki.

---

## Checklist Kesiapan Jawab Cepat (Cheat Sheet)

- Bisa menggambar 7 node LangGraph (`clone_and_scan` -> `reachability_triage` -> `patch_generation` -> `sandbox_verification` <-> `reflection_and_retry` -> `human_approval` -> `pr_delivery`).
- Bisa menjelaskan beda **Trivy (SCA)** vs **Semgrep (SAST)** dan peran **Reachability Triage** menekan *alert fatigue*.
- Bisa menjelaskan mengapa memakai **Docker-outside-of-Docker (`--volumes-from`)** dan bagaimana **Two-Stage Sandbox** menjaga keamanan sekaligus menguji kode nyata.
- Bisa bersikap objektif saat ditanya keterbatasan sistem (misalnya: dampak *breaking change* pada *major version upgrade* untuk multi-file call sites, dan pembatasan batch maksimal 10 issue per PR).

