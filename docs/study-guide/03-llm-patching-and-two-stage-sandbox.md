# Langkah 3: AI Patch Engineering, Two-Stage Sandbox & Reflection Loop

## 1. Multi-Provider LLM Routing (`LiteLLMClient` & `AgyClient`)

Factory [`create_llm_client`](file:///d:/projekanaja/security-auditing/agent-core/src/llm/client.py#L130-L137) milih mesin AI secara otomatis sesuai isi `settings.llm_provider`:

```mermaid
flowchart LR
    Factory["create_llm_client"] -->|"LLM_PROVIDER=agy"| Agy["AgyClient (SDK / CLI OAuth, timeout 180s)"]
    Factory -->|"LLM_PROVIDER=litellm"| Client["LiteLLMClient (/chat/completions OpenAI Format)"]
    Client --> Proxy["LiteLLM Proxy (:4000)"]
    Proxy <-->|"RPM / TPM & Routing"| Redis["Redis Queue"]
    Proxy -->|"Log Cost / Usage"| PG["PostgreSQL"]
    Proxy -->|"triage-model (temp 0.0)"| Gemini["Tier 2: Gemini 2.0 Flash"]
    Gemini -->|"Fail / 429"| OpenAIMini["Backup: GPT-4o-mini -> Ollama qwen2.5:7b"]
    Proxy -->|"patch-model (temp 0.1)"| Claude["Tier 1: Claude 3.5 Sonnet"]
    Claude -->|"Fail / 429"| OpenAI["Backup: GPT-4o -> Ollama qwen2.5:14b"]
```

- **LiteLLM Proxy (`litellm`)** — [`LiteLLMClient`](file:///d:/projekanaja/security-auditing/agent-core/src/llm/client.py#L10-L128):
  - Memisahkan model berdasarkan tugasnya di [`litellm-config.yaml`](file:///d:/projekanaja/security-auditing/litellm-config.yaml):
    - `triage-model` (`gemini/gemini-2.0-flash`, cadangan `gpt-4o-mini` -> `ollama/qwen2.5-coder:7b`) dengan `temperature=0.0` biar cepat dan konsisten waktu menyaring temuan.
    - `patch-model` (`anthropic/claude-3-5-sonnet`, cadangan `gpt-4o` -> `ollama/qwen2.5-coder:14b`) dengan `temperature=0.1` biar hasil editan kodenya rapi dan akurat.
  - Pakai *usage-based routing* lewat Redis, dan otomatis pindah ke Ollama lokal kalau API cloud lagi limit/mati.
- **Antigravity OAuth Session (`agy`)** — [`AgyClient`](file:///d:/projekanaja/security-auditing/agent-core/src/llm/agy_client.py):
  - Bisa jalan lewat Python SDK atau CLI subprocess (`timeout=180s`), dan otomatis memotong file yang kebesaran di batas `MAX_SAFE_FILE_CHARS = 75_000` karakter.

---

## 2. Node 3: Bikin Patch Sekaligus (`patch_generation_node`)

Ada di [`SecurityAgentNodes.patch_generation_node`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L332-L472):

```mermaid
flowchart TD
    In["Kandidat Actionable"] --> Remap["_resolve_target_file (Lockfile ke Manifest)"]
    Remap --> Dedup["Deduplikasi (vuln_id, target_file, package_name)"]
    Dedup --> Cap["Batasi maksimal max_bundled_vulns (default 10)"]
    Cap --> CheckRetry{"retry_count lebih dari 0?"}
    CheckRetry -->|"Ya"| CleanGit["git checkout -- . (Bersihkan patch gagal sebelumnya)"]
    CheckRetry -->|"Tidak"| LoopItem["Loop per item kandidat"]
    CleanGit --> LoopItem
    LoopItem --> ReadDisk["Baca isi file terbaru (stacked edits)"]
    ReadDisk --> LLMCall["generate_code_patch (+ stderr jika retry)"]
    LLMCall --> Guard{"_extract_and_validate_patch"}
    Guard -->|"File kosong / kepotong ekstrem"| Skip["Skip item & catat WARN"]
    Guard -->|"Valid"| WriteFile["Tulis revisi ke target_file di disk"]
    WriteFile --> NextItem{"Masih ada kandidat?"}
    Skip --> NextItem
    NextItem -->|"Ya"| LoopItem
    NextItem -->|"Tidak"| Diff["Hitung cumulative difflib.unified_diff"]
```

### Trik Penting di Node 3
1. **Belokkan Lockfile ke Manifest (`_resolve_target_file`)**:
   Trivy sering nunjuk file lock seperti `yarn.lock`, `package-lock.json`, `composer.lock`, `Pipfile.lock`, atau `poetry.lock`. Kalau AI disuruh ngedit lockfile langsung, hash-nya gampang rusak. Jadi [`_resolve_target_file`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L285-L306) memetakan lockfile ke file manifest-nya (`package.json`, `composer.json`, `Pipfile`, `pyproject.toml`).
2. **Deduplikasi & Batas Batch (`max_bundled_vulns = 10`)**:
   Kandidat yang target `(vuln_id, target_file, package_name)`-nya kembar digabung jadi satu, lalu dibatasi maksimal `10` item per siklus supaya PR-nya nggak kepanjangan dan gampang direview.
3. **Edit Bertumpuk & Bersih-Bersih Saat Retry**:
   - Tiap putaran loop selalu baca isi file terbaru dari disk, jadi kalau ada beberapa CVE di satu `package.json`, perbaikannya numpuk rapi (nggak saling timpa).
   - Kalau masuk ke percobaan ulang (`retry_count > 0`), file dikembalikan dulu ke kondisi awal (`git checkout -- .`) biar editan yang gagal tadi nggak nyampur.
4. **Penjaga Keamanan AST (`_extract_and_validate_patch`)**:
   - Prompt pakai aturan **Rule of Least AST Mutation**: AI dilarang ngubah baris di luar konteks bug atau refactor aneh-aneh.
   - [`_extract_and_validate_patch`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L309-L330) ngecek hasil kode dari AI; kalau ternyata filenya jadi kosong atau kepotong hampir habis (`len(orig_lines) > 8` jadi `< 3`), editannya langsung ditolak.
5. **Hitung Diff Gabungan**:
   Menghitung `difflib.unified_diff` dari awal sebelum loop sampai akhir semua file berubah buat dimasukin ke deskripsi PR.

---

## 3. Node 4 & 5: Two-Stage Isolated Sandbox & Reflection Loop

```mermaid
flowchart LR
    WorkDir["work_dir (Repo Asli)"] -->|"Copy tanpa .git / node_modules / vendor"| Staging["Staging Dir (.sandbox_staging/uuid)"]
    Staging -->|"Stage 1: --network bridge + --ignore-scripts"| Provision["Install Dependencies"]
    Provision -->|"Gagal (404 / conflict)"| Reflect["Reflection Loop (retry_count + 1)"]
    Provision -->|"Berhasil"| Verify["Stage 2: --network none (Test / Build / Syntax Fallback)"]
    Verify -->|"Exit 0"| Clean["Hapus Staging -> Human Approval"]
    Verify -->|"Exit != 0"| Reflect
```

### Kenapa Pakai Two-Stage Staged Sandbox?
Kodenya ada di [`DockerSandboxRunner`](file:///d:/projekanaja/security-auditing/agent-core/src/sandbox/docker_runner.py#L34-L459):

1. **Salin ke Folder Staging Terpisah (`_prepare_staging_dir` & `_cleanup_staging_dir`)**:
   - Repo target disalin dulu ke folder sementara terisolasi di named volume `secbot_sandbox_staging` (`/sandbox_staging/run-<uuid>`, dengan fallback `/app/workspace/.sandbox_staging/<uuid>`), di luar `work_dir` repo asli. Karena pakai dedicated staging volume, container sandbox nggak ikut mewarisi mount sensitif (`.env`, `docker.sock`).
   - Gunanya: `node_modules/`, `vendor/`, `.sandbox_venv/`, atau file hasil build nggak bakal nyampah di `work_dir`, jadi saat `git add -A` buat bikin PR, folder raksasa itu nggak bakal ikut ke-commit.
   - Selesai atau error sekalipun, folder staging pasti dihapus di blok `finally`.
2. **Stage 1 — Install Library (`network="bridge"`)**:
   - Mengunduh paket sesuai manifest baru (`npm install --package-lock=false --no-audit --no-fund --ignore-scripts`, `pip install` ke `.sandbox_venv`, `composer update --no-scripts --no-plugins`, atau `go mod download`).
   - **Pengaman**: Flag `--ignore-scripts` (npm) dan `--no-scripts --no-plugins` (composer) aktif by default (`sandbox_ignore_install_scripts=True`) supaya script `postinstall` nakal dari luar nggak ikut kejalanin waktu ada internet.
   - **Aman sama Lockfile**: Pakai `--package-lock=false` biar `npm install` nggak ngambek gara-gara `package-lock.json` lama belum sinkron sama `package.json` yang baru diedit AI.
   - Kalau Stage 1 gagal (misalnya AI ngarang versi yang mengembalikan `404 Not Found`), node `sandbox_verification` nggak men-skip-nya, tapi melemparnya ke Reflection Loop (`stage_failed="stage1_install"`).
3. **Stage 2 — Tes Offline Total (`network="none"`)**:
   - Menjalankan unit test dengan internet diputus total (`--network none`) dan `CI=true` (biar runner seperti Jest/Vitest nggak nunggu input interaktif).
   - **Fallback Build / Typecheck / Syntax Check (`sandbox_allow_build_fallback=True`)**: Kalau repo belum punya unit test (`scripts.test` kosong atau `pytest` exit code `5` "0 tests collected"), runner otomatis ngejalanin `npm run typecheck` / `npm run build` / `tsc --noEmit`, `python -m compileall -q .`, atau `php -l` biar error API/sintaks tetap ketahuan.
4. **Reflection Loop ([`reflection_and_retry_node`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L567-L575))**:
   - Kalau test atau install gagal dan `retry_count < max_retries`, log error (`test_output`) dikirim balik ke prompt AI pada percobaan selanjutnya supaya AI betulin patch-nya berdasar bukti `stderr` asli.

---

## 4. Keterbatasan yang Perlu Diakui Jujur Saat Interview

- **Major Library Upgrade & Breaking Changes**: Kalau cuma naik versi patch/minor, edit manifest biasanya langsung beres. Tapi kalau perbaikannya butuh *major version bump* yang ngubah cara panggil API library-nya, `patch_generation_node` saat ini baru ngedit file target temuannya (manifest) per item, belum otomatis nyari dan ngubah semua kode pemanggilnya (*call sites*) di folder aplikasi (pengembangan berikutnya bisa nyambungin daftar file referensi dari `ReachabilityAnalyzer` ke multi-file patcher).

---

## Bekal Jawaban Interview

- **Gimana menjaga supaya container test yang ngejalanin kode luar nggak bisa nyolong data atau kena SSRF?**
  Di Stage 2, container selalu dikasih `--network none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, batas `--memory`, `--cpus` (otomatis di-clamp lewat `_effective_cpu_limit()` ke jumlah CPU host supaya nggak gagal exit code `125` di VPS 1 vCPU), `--pids-limit`, `--tmpfs /tmp`, dan hanya me-mount volume staging terisolasi (`secbot_sandbox_staging`). Internet cuma dibuka sebentar di Stage 1 khusus package manager dengan lifecycle scripts dimatikan (`--ignore-scripts` / `--no-scripts`).
- **Gimana kalau AI halusinasi versi package yang nggak ada?**
  Stage 1 langsung nyoba resolusi ke registry beneran; kalau keluar `404 Not Found` atau konflik dependensi, `sandbox_verification_node` ngecek `stage_failed == "stage1_install"` dan langsung masukin ke Reflection Loop (nggak di-bypass).
