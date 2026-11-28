# Langkah 4: Bundled GitHub PR, Alur HITL & Telegram Bot

## 1. Bundled Pull Request (`pr_delivery_node` & `GitHubClient`)

Kalau satu repo punya 10 CVE terus bot buka 10 Pull Request terpisah, developer bakal pusing dan PR-nya sering tabrakan. Jadi sistem ini pakai cara **Bundled Remediation**:

Di [`SecurityAgentNodes.pr_delivery_node`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L655-L883):
1. **Anti-Dobel (`Idempotency Guard`)**: Kalau `state.get("pr_url")` sudah terisi, proses dilewati biar nggak bikin PR dua kali.
2. **Penamaan Branch & Judul**:
   - Kalau lebih dari 1 isu (`is_batch`): nama branch jadi `fix/security-batch-<run_id>` dan judul `fix(security): resolve <N> vulnerabilities`.
   - Kalau cuma 1 isu: `fix/<vuln_id>`.
3. **Proses Git Otomatis**:
   Set identitas bot, bersihin `.git/index.lock` kalau sempat nyangkut, `git checkout -B <branch>`, `git add -A`, `git commit`, lalu `git push --force` pakai `GITHUB_TOKEN`.
4. **Isi PR yang Lengkap ([`GitHubClient.format_pr_body`](file:///d:/projekanaja/security-auditing/agent-core/src/vcs/github.py#L32-L105))**:
   Bikin tabel rapi di deskripsi PR (isi `Vulnerability ID`, `Source`, `Severity`, `Target File`, `Package / Detail`), status sandbox (`PASSED` atau `SKIPPED`), potongan log tes di dalam `<details>`, dan blok `diff`.

---

## 2. Dua Mode Persetujuan Manusia (HITL)

Diatur lewat variable `APPROVAL_WORKFLOW_MODE` di [`human_approval_gate`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L588-L653):

```mermaid
sequenceDiagram
    participant Sandbox as Sandbox Verification (Lolos)
    participant Gate as human_approval_gate
    participant Deliver as pr_delivery_node + GitHub
    participant N8N as n8n Webhook
    participant TG as Telegram Bot + Engineer

    alt Mode A: auto_pr_approve_merge (Default)
        Sandbox->>Gate: is_verified = True
        Gate->>Deliver: human_approved = True (Langsung buka PR)
        Deliver->>TG: send_pr_merge_prompt (APPROVE and MERGE / CLOSE PR)
        TG->>Deliver: Engineer klik MERGE -> Squash Merge PR
    else Mode B: strict_hitl_open_pr
        Sandbox->>Gate: is_verified = True
        Gate->>N8N: POST /security-bot-approval
        alt n8n tidak nyambung
            Gate->>TG: Fallback send_approval_prompt (APPROVE Open PR / REJECT)
        end
        TG->>Deliver: Setelah klik APPROVE -> baru push branch dan buka PR
    end
```

| Mode | Alurnya Gimana? | Cocok Dipakai Kapan? |
| :--- | :--- | :--- |
| **`auto_pr_approve_merge` (Default / Option A)** | Patch yang lolos tes langsung dibuatin branch + PR di GitHub dulu (`human_approved = is_verified`), baru Telegram ngirim tombol `[APPROVE & MERGE]`, `[TINJAU PR]`, sama `[CLOSE PR]` langsung lewat `TelegramBotService` (tanpa butuh `n8n`). | Enak buat sehari-hari karena engineer bisa klik link PR buat lihat diff visual & hasil verifikasi sebelum pencet merge dari Telegram. |
| **`strict_hitl_open_pr`** | Pipeline berhenti sebelum `git push`/bikin PR, ngirim request izin ke **n8n webhook** (jika profile `n8n` diaktifkan) atau otomatis fallback langsung ke `TelegramBotService` bawa tombol `[APPROVE] Open PR` / `[REJECT]`. | Dipakai kalau aturan kantor melarang bot nge-push branch atau bikin PR apa pun ke repo GitHub sebelum diizinin manusia. |

---

## 3. Cara Kerja `TelegramBotService` ([`telegram_bot.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/telegram_bot.py))

Bot jalan di background bareng FastAPI (`lifespan` di [`main.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/main.py#L32-L42)) pakai long-polling `getUpdates` (didahului `deleteWebhook` waktu nyala supaya nggak bentrok), dan juga nyediain endpoint opsional `/api/telegram/webhook`.

```mermaid
flowchart LR
    subgraph Inbound["Alur Masuk (Perintah & Tombol)"]
        Poll["_poll_loop (self._http_client getUpdates timeout 20-30s)"] --> Dispatch["process_message / process_callback_query"]
        Webhook["POST /api/telegram/webhook"] --> Dispatch
        Dispatch --> Auth{"Cek TELEGRAM_CHAT_ID (fail-closed)"}
        Auth --> Actions["/scan, /status, /stop, MERGE, CLOSE, APPROVE, REJECT"]
    end

    subgraph Outbound["Alur Keluar yang Tahan Banting (send_message)"]
        Caller["pr_delivery_node / Bot Handler"] --> IsoClient["Client httpx.AsyncClient(timeout=20.0) terpisah per request"]
        IsoClient --> Resp{"HTTP Response / Exception?"}
        Resp -->|"200 OK"| Done["Catat sukses di StepLogger"]
        Resp -->|"Timeout / 5xx"| Retry["Exponential backoff (1s, 2s) maks 3x"]
        Resp -->|"429 Too Many Requests"| WaitRetry["Ikuti retry_after lalu ulangi"]
        Resp -->|"4xx non-429"| Abort["Berhenti cepat + catat detail error"]
    end
```

### Fitur Interaktif Bot
- **Whitelist Chat ID (Fail-Closed)**: `TELEGRAM_CHAT_ID` wajib diset; hanya pesan/callback dari chat ID yang cocok yang diizinkan menjalankan perintah atau klik tombol merge.
- **Perintah Bot**:
  - `/scan`: Munculin tombol pilih repo, atau ketik langsung `/scan <nama_repo|git_url> [branch]`, atau `/scan scheduled` buat audit semua repo yang dicentang di tabel `scheduled_repositories`.
  - `/status`: Tampilin daftar run terakhir dan statusnya (`RUNNING`, `PR_CREATED`, `PR_MERGED`, `COMPLETED`, `FAILED`, `STOPPED`).
  - `/stop [run_id]`: Membatalkan task audit yang lagi jalan secara rapi (`asyncio.CancelledError`) dan nyatet di step logger.
- **Aksi Tombol Callback**:
  - `MERGE:<run_id>:<pr_number>`: Manggil `GitHubClient.merge_pull_request(..., merge_method="squash")`, ubah status jadi `PR_MERGED`, dan simpan ke database.
  - `CLOSE:<run_id>:<pr_number>`: Manggil `GitHubClient.close_pull_request(...)` tanpa merge (`PR_CLOSED`).
  - `APPROVE:<run_id>` / `REJECT:<run_id>`: Dipakai di mode strict HITL sebelum buka PR.
  - `SCAN:<repo_name>`: Mulai audit waktu user klik nama repo dari inline keyboard.

---

## 4. Dashboard UI, GitHub OAuth Logout & Built-in Cron Scheduler

- **Dashboard Ala GitHub Actions**: Endpoint `/api/runs`, `/api/runs/{run_id}`, `/scan/dispatch`, `/scan/scheduled/dispatch`, dan `/api/schedule/repos` bikin tampilan progress per langkah secara real-time, filter status, plus live terminal log.
- **Built-in Cron Scheduler ([`cron.py`](file:///d:/projekanaja/security-auditing/agent-core/src/scheduler/cron.py))**: `CronScheduler` berjalan ringan di background `asyncio` loop `security-agent-core` (~0% CPU saat idle, tanpa butuh container `n8n`). Konfigurasi ekspresi cron 5-field (`0 2 * * *`), timezone IANA (`tzdata`), status `enabled`, serta waktu `next_run_at`/`last_run_status` tersimpan di tabel `scheduler_config` PostgreSQL dan bisa diatur langsung lewat tab **Scheduled Multi-Repo** (`GET/POST /api/schedule/config`).
- **GitHub OAuth Account Selection & Logout ([`github_routes.py`](file:///d:/projekanaja/security-auditing/agent-core/src/api/github_routes.py))**: Login OAuth mengirim parameter `prompt=select_account` agar GitHub menampilkan pemilih akun, dan tombol **Logout** (`POST /api/github/logout`, alias `/api/github/disconnect`) mencabut grant OAuth di GitHub (`DELETE /applications/{client_id}/grant`), menghapus token di disk/PostgreSQL, serta mereset daftar repo di UI.

---

## Bekal Jawaban Interview

- **Kenapa pakai Bundled PR dibanding 1 CVE = 1 PR?**
  Biar nggak nyampah di PR list, mencegah *merge conflict* antar banyak PR yang sama-sama ngedit `package.json`, dan sekali jalan sandbox test sudah ngeverifikasi seluruh kombinasi perbaikannya.
- **Kenapa client HTTP buat `send_message` dipisah dari `getUpdates`?**
  Long-polling `getUpdates` nahan koneksi 20-30 detik terus-terusan; pakai `httpx.AsyncClient(timeout=20.0)` terpisah plus 3x exponential backoff mencegah kirim pesan notif kena timeout atau rebutan pool koneksi.
- **Kenapa pakai squash merge (`merge_method="squash"`) di tombol Telegram?**
  Biar history commit di branch utama (`main`) tetap bersih: satu batch perbaikan masuk sebagai satu commit yang jelas.
