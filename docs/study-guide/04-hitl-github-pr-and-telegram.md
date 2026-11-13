# Langkah 4: Bundled GitHub PR, HITL Workflow & Telegram Bot

## 1. Bundled Pull Request (`pr_delivery_node` & `GitHubClient`)

Mengirim 1 Pull Request untuk setiap 1 CVE di proyek nyata akan membanjiri maintainer dengan puluhan PR terpisah. Sistem ini memakai mekanisme **Bundled Remediation**:

Di [`SecurityAgentNodes.pr_delivery_node`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L655-L883):
1. **Idempotency Guard**: Jika `state.get("pr_url")` sudah ada, delivery dilewati agar tidak membuat PR ganda.
2. **Branch & Title Naming**:
   - Jika > 1 issue (`is_batch`): branch dinamai `fix/security-batch-<run_id>` dan judul `fix(security): resolve <N> vulnerabilities`.
   - Jika 1 issue: branch `fix/<vuln_id>`.
3. **Git Workflow Otomatis**:
   Menginisialisasi identitas bot, membersihkan `.git/index.lock` yang mungkin tertinggal, `git checkout -B <branch>`, `git add -A`, `git commit`, lalu `git push --force` menggunakan `GITHUB_TOKEN`.
4. **Rich PR Body ([`GitHubClient.format_pr_body`](file:///d:/projekanaja/security-auditing/agent-core/src/vcs/github.py#L32-L105))**:
   Menghasilkan tabel markdown berisi daftar seluruh kerentanan yang diperbaiki (`Vulnerability ID`, `Source`, `Severity`, `Target File`, `Package / Detail`), status verifikasi sandbox (`PASSED` atau `SKIPPED (OFFLINE ENVIRONMENT)`), cuplikan log test dalam tag `<details>`, serta blok `diff`.

---

## 2. Dua Mode Human-in-the-Loop (HITL)

Diatur oleh variabel environment `APPROVAL_WORKFLOW_MODE` pada [`human_approval_gate`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L588-L653):

| Mode | Alur Kerja | Kapan Dipakai |
| :--- | :--- | :--- |
| **`auto_pr_approve_merge` (Default / Option A)** | Patch terverifikasi langsung dibuatkan branch + Pull Request di GitHub terlebih dahulu (`human_approved = is_verified`), lalu Telegram mengirim tombol `[APPROVE & MERGE]`, `[TINJAU PR]`, dan `[CLOSE PR]`. | Memudahkan engineer melihat diff visual dan hasil CI GitHub Actions langsung di PR sebelum memutuskan merge/close dari Telegram. |
| **`strict_hitl_open_pr`** | Pipeline berhenti sebelum `git push`/PR, mengirim payload approval ke **n8n webhook** (atau fallback langsung ke `telegram_service.send_approval_prompt` jika n8n tidak terjangkau) dengan tombol `[APPROVE] Open PR` / `[REJECT]`. | Kebijakan ketat organisasi di mana bot tidak boleh membuat branch/PR di remote GitHub tanpa izin manusia terlebih dahulu. |

---

## 3. Arsitektur `TelegramBotService` ([`telegram_bot.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/telegram_bot.py))

Bot berjalan secara asinkron di lifecycle FastAPI (`lifespan` pada [`main.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/main.py#L32-L42)) menggunakan long-polling `getUpdates` (didahului `deleteWebhook` saat startup agar tidak bentrok dengan polling), serta menyediakan endpoint webhook opsional `/api/telegram/webhook`.

### Fitur Interaktif Bot
- **Otorisasi Chat**: Jika `TELEGRAM_ALLOWED_CHAT_IDS` diatur, hanya chat ID terotorisasi yang boleh mengeksekusi perintah atau menekan tombol approval.
- **Perintah Tersedia**:
  - `/scan`: Menampilkan picker interaktif repository via inline keyboard, atau langsung `/scan <nama_repo|git_url> [branch]`, serta `/scan scheduled` untuk menjalankan semua repo aktif pada tabel `scheduled_repositories`.
  - `/status`: Menampilkan daftar run terbaru beserta status (`RUNNING`, `PR_CREATED`, `PR_MERGED`, `COMPLETED`, `FAILED`, `STOPPED`).
  - `/stop [run_id]`: Membatalkan asyncio task pipeline yang sedang berjalan secara graceful (`asyncio.CancelledError`) dan menandai step logger terhenti.
- **Callback Buttons**:
  - `MERGE:<run_id>:<pr_number>`: Memanggil `GitHubClient.merge_pull_request(..., merge_method="squash")`, memperbarui status run menjadi `PR_MERGED`, dan mem-persist ke DB.
  - `CLOSE:<run_id>:<pr_number>`: Memanggil `GitHubClient.close_pull_request(...)` tanpa merge (`PR_CLOSED`).
  - `APPROVE:<run_id>` / `REJECT:<run_id>`: Untuk mode strict HITL sebelum membuka PR.
  - `SCAN:<repo_name>`: Memicu audit dari picker inline keyboard.

### Reliabilitas Jaringan (`send_message`)
Pada pengiriman pesan keluar ([`send_message`](file:///d:/projekanaja/security-auditing/agent-core/src/api/telegram_bot.py#L98-L152)):
- Menggunakan `httpx.AsyncClient(timeout=20.0)` terpisah per pemanggilan agar tidak berebut koneksi/pool dengan loop `getUpdates` yang sedang menahan koneksi 20–30 detik.
- Melakukan hingga `max_attempts = 3` kali percobaan dengan exponential backoff (`1.0s`, `2.0s`) untuk timeout/error jaringan atau HTTP `5xx`, menghormati `retry_after` saat HTTP `429`, dan langsung berhenti pada HTTP `4xx` non-429.
- Mencatat tipe exception eksplisit (`{type(e).__name__}: {e!r}`) dan status keberhasilan ke `step_logger` di `pr_delivery_node`.

---

## 4. Dashboard UI & Scheduler

- **GitHub Actions-Style Live Pipeline UI**: Endpoint `/api/runs`, `/api/runs/{run_id}`, `/scan/dispatch`, `/scan/scheduled/dispatch`, dan `/api/schedule/repos` memberi tampilan stepper progress real-time, filter status, dan live terminal logs per tahap.
- **Multi-Repo Scheduled Scanning**: Repository terpilih disimpan di PostgreSQL (`scheduled_repositories`) dan dapat dipicu serentak melalui scheduler internal maupun perintah `/scan scheduled`.

---

## Poin Kunci untuk Menjawab Pertanyaan Interview

- **Kenapa memakai Bundled PR dibanding 1 CVE = 1 PR?**
  Mengurangi noise review bagi developer, menghindari *merge conflict* antar banyak PR yang menyentuh `package.json` yang sama, dan memanfaatkan satu siklus sandbox test untuk memverifikasi seluruh kombinasi patch sekaligus.
- **Mengapa memilih squash merge (`merge_method="squash"`) saat approval Telegram?**
  Menjaga riwayat commit di branch utama (`main`) tetap bersih menjadi satu commit bermakna per batch remediasi keamanan.

