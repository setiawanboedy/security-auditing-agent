# Langkah 3: AI Patch Engineering, Two-Stage Sandbox & Reflection Loop

## 1. Multi-Provider LLM Routing (`LiteLLMClient` & `AgyClient`)

Factory [`create_llm_client`](file:///d:/projekanaja/security-auditing/agent-core/src/llm/client.py#L130-L137) memilih provider secara dinamis berdasarkan `settings.llm_provider`:
- **LiteLLM Proxy (`litellm`)** — [`LiteLLMClient`](file:///d:/projekanaja/security-auditing/agent-core/src/llm/client.py#L10-L128):
  - Memisahkan peran model di [`litellm-config.yaml`](file:///d:/projekanaja/security-auditing/litellm-config.yaml):
    - `triage-model` (`gemini/gemini-2.0-flash`, fallback `gpt-4o-mini` -> `ollama/qwen2.5-coder:7b`) dengan `temperature=0.0` untuk triage cepat yang deterministik.
    - `patch-model` (`anthropic/claude-3-5-sonnet`, fallback `gpt-4o` -> `ollama/qwen2.5-coder:14b`) dengan `temperature=0.1` untuk generasi patch yang presisi.
  - Menggunakan *usage-based routing* berbasis Redis serta mekanisme fallback otomatis ke Ollama lokal jika API cloud gagal/rate-limited.
- **Antigravity OAuth Session (`agy`)** — [`AgyClient`](file:///d:/projekanaja/security-auditing/agent-core/src/llm/agy_client.py):
  - Mendukung eksekusi via Python SDK maupun subprocess CLI (`timeout=180s`), serta memotong file raksasa pada batas aman `MAX_SAFE_FILE_CHARS = 75_000`.

---

## 2. Node 3: Bundled Patch Generation (`patch_generation_node`)

Diimplementasikan pada [`SecurityAgentNodes.patch_generation_node`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L332-L472):

### Mekanisme Penting di Node 3
1. **Lockfile Remapping (`_resolve_target_file`)**:
   Trivy sering melaporkan temuan pada lockfile mesin seperti `yarn.lock`, `package-lock.json`, `composer.lock`, `Pipfile.lock`, atau `poetry.lock`. Mengedit lockfile secara manual oleh LLM sangat rawan merusak hash integritas. Karena itu [`_resolve_target_file`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L285-L306) memetakan lockfile ke manifest yang semestinya diedit (`package.json`, `composer.json`, `Pipfile`, `pyproject.toml`).
2. **Deduplikasi & Batch Cap (`max_bundled_vulns = 10`)**:
   Setelah target di-remap, kandidat dideduplikasi berdasarkan tuple `(vuln_id, target_file, package_name)` lalu dibatasi maksimal `10` item per batch agar satu Pull Request tetap terukur dan mudah di-review.
3. **Stacked Patching & Git Cleanup Saat Retry**:
   - Pada setiap item di loop, node selalu membaca ulang konten file terbaru dari disk agar beberapa perbaikan pada manifest/file yang sama bertumpuk (*stack*) secara bersih, bukan saling menimpa.
   - Jika sedang mengulang dari reflection loop (`retry_count > 0`), working tree dibersihkan dahulu (`git checkout -- .`) sehingga patch yang sebelumnya gagal tidak bercampur dengan percobaan baru.
4. **Prompt & AST Safety Guard (`_extract_and_validate_patch`)**:
   - Prompt menerapkan **Rule of Least AST Mutation**: LLM diwajibkan hanya mengubah baris yang dibutuhkan untuk patch/upgrade tanpa refactoring spekulatif.
   - [`_extract_and_validate_patch`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L309-L330) mengekstrak blok kode terbesar lalu menolak mutasi berbahaya apabila output LLM mengosongkan file atau memangkas hampir seluruh baris (`len(orig_lines) > 8` menjadi `< 3`).
5. **Cumulative Unified Diff**:
   Menghitung `difflib.unified_diff` dari konten awal sebelum loop vs konten akhir seluruh file yang tersentuh untuk dikirim ke deskripsi PR.

---

## 3. Node 4 & 5: Two-Stage Isolated Sandbox & Reflection Loop

```mermaid
flowchart LR
    WorkDir["work_dir (Repo Asli)"] -->|"Copy tanpa .git/node_modules/vendor"| Staging["Staging Dir (.sandbox_staging/uuid)"]
    Staging -->|"Stage 1: --network bridge + --ignore-scripts"| Provision["Install Dependencies"]
    Provision -->|"Gagal (404 / conflict)"| Reflect["Reflection Loop (retry_count + 1)"]
    Provision -->|"Berhasil"| Verify["Stage 2: --network none (Test / Build / Syntax Fallback)"]
    Verify -->|"Exit 0"| Clean["Cleanup Staging -> Human Approval"]
    Verify -->|"Exit != 0"| Reflect
```

### Mengapa Harus Two-Stage Staged Sandbox?
Diimplementasikan pada [`DockerSandboxRunner`](file:///d:/projekanaja/security-auditing/agent-core/src/sandbox/docker_runner.py#L34-L459):

1. **Staging Copy Terisolasi (`_prepare_staging_dir` & `_cleanup_staging_dir`)**:
   - Repo target disalin ke `/app/workspace/.sandbox_staging/<uuid>` (di luar `work_dir`, namun masih di volume yang dibagikan dengan Docker daemon via `--volumes-from security-agent-core`).
   - Manfaat utamanya: `node_modules/`, `vendor/`, `.sandbox_venv/`, atau artifact build tidak pernah mengotori `work_dir`, sehingga `git add -A` saat membuat PR tidak akan pernah ikut meng-commit ratusan MB dependensi.
   - Direktori staging selalu dihapus di blok `finally`.
2. **Stage 1 — Dependency Provisioning (`network="bridge"`)**:
   - Mengunduh paket yang baru diperbarui pada manifest hasil patch (`npm install --package-lock=false --no-audit --no-fund --ignore-scripts`, `pip install` ke `.sandbox_venv`, `composer update --no-scripts --no-plugins`, atau `go mod download`).
   - **Keamanan**: Flag `--ignore-scripts` (npm) dan `--no-scripts --no-plugins` (composer) aktif secara default (`sandbox_ignore_install_scripts=True`) untuk mencegah eksekusi `postinstall` script berbahaya saat container terhubung jaringan.
   - **Lockfile safety**: `--package-lock=false` dipakai agar `npm install` tidak gagal karena `package-lock.json` lama tidak cocok dengan versi baru di `package.json`.
   - Jika Stage 1 gagal (misalnya versi package hasil halusinasi LLM mengembalikan `404 Not Found`), kegagalan **tidak** dianggap missing runner, melainkan diteruskan ke Reflection Loop (`stage_failed="stage1_install"`).
3. **Stage 2 — Offline Verification (`network="none"`)**:
   - Menjalankan unit test dengan jaringan dimatikan total (`--network none`) dan `CI=true` (mencegah test runner seperti Jest/Vitest masuk mode watch interaktif).
   - **Fallback Build / Typecheck / Syntax Check (`sandbox_allow_build_fallback=True`)**: Jika repo belum memiliki test suite (`scripts.test` kosong atau `pytest` keluar dengan exit code `5` "0 tests collected"), runner melakukan pemeriksaan `npm run typecheck` / `npm run build` / `tsc --noEmit`, `python -m compileall -q .`, atau `php -l` agar error sintaks/API tetap terdeteksi.
4. **Reflection Loop ([`reflection_and_retry_node`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L567-L575))**:
   - Jika test atau install gagal dan `retry_count < max_retries`, error (`test_output`) diumpankan kembali ke prompt LLM pada iterasi berikutnya agar LLM memperbaiki patch berdasarkan bukti `stderr` nyata.

---

## 4. Batasan Jujur Sistem Saat Ini (Penting Saat Interview!)

- **Major Library Upgrade & Breaking Changes**: Untuk patch/minor upgrade, menaikkan versi pada file manifest umumnya aman. Namun apabila patch melibatkan *major version bump* yang mengubah signature API library, `patch_generation_node` saat ini hanya mengedit file target temuan (manifest) per item dan belum otomatis memigrasikan seluruh *call sites* di kode aplikasi (rencana pengembangannya menghubungkan `search_package_references` dari `ReachabilityAnalyzer` ke multi-file patcher).

---

## Poin Kunci untuk Menjawab Pertanyaan Interview

- **Bagaimana menjaga agar container test yang menjalankan kode tidak tepercaya tetap aman dari serangan SSRF atau eksfiltrasi data?**
  Eksekusi test/kode aplikasi di Stage 2 selalu memakai `--network none`, `--memory`, `--cpus`, `--pids-limit`, dan `--tmpfs /tmp`. Akses jaringan hanya diberikan pada Stage 1 untuk package manager dengan lifecycle scripts dimatikan (`--ignore-scripts` / `--no-scripts`).
- **Bagaimana menangani halusinasi versi package oleh LLM?**
  Stage 1 langsung menguji resolusi versi terhadap registry nyata; jika muncul `404 Not Found` atau dependency conflict, `sandbox_verification_node` mendeteksi `stage_failed == "stage1_install"` dan memaksa masuk Reflection Loop (bukan membypass verifikasi).

