# Langkah 2: LangGraph State Machine, Scanners & Reachability Triage

## 1. Kenapa Pakai LangGraph State Machine?

Alur audit keamanan nggak cocok dibuat sebagai skrip lurus satu arah (*linear chain*) karena proses benerin kode itu butuh **cabang kondisi dan coba-ulang**:
- Kalau nggak ketemu kerentanan, ya langsung berhenti aja (*early exit*), nggak usah buang kuota AI atau bikin PR kosong.
- Kalau semua temuan ternyata *dead code* (library-nya nggak pernah dipakai), berhenti juga.
- Kalau patch AI malah bikin unit test atau build error, alur harus **muter balik** ke pembuat patch sambil ngasih lihat pesan `stderr` gagalnya (*reflection loop*).

Orkestrasi 7 node ini disusun di [`workflow.py`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/workflow.py):

```mermaid
flowchart TD
    START(("START")) --> CloneScan["1. clone_and_scan"]
    CloneScan -->|"detected_vulns lebih dari 0"| Triage["2. reachability_triage"]
    CloneScan -->|"detected_vulns == 0"| ENDNode(("END"))
    Triage -->|"active_vuln != None"| Patch["3. patch_generation"]
    Triage -->|"active_vuln == None"| ENDNode
    Patch --> Sandbox["4. sandbox_verification"]
    Sandbox -->|"is_verified == True"| Approval["6. human_approval"]
    Sandbox -->|"gagal dan retry masih tersisa"| Reflect["5. reflection_and_retry"]
    Sandbox -->|"gagal dan retry habis"| ENDNode
    Reflect --> Patch
    Approval -->|"human_approved == True"| PR["7. pr_delivery"]
    Approval -->|"menunggu atau ditolak"| ENDNode
    PR --> ENDNode
```

Semua data yang oper-operan antar node dibungkus rapi dalam model Pydantic [`SecurityAgentState`](file:///d:/projekanaja/security-auditing/agent-core/src/schemas/state.py#L34-L52) (isinya `work_dir`, `detected_vulns`, `active_vuln`, `remediated_vulns`, `generated_diff`, `test_output`, `retry_count`, `is_verified`, `sandbox_skipped`, `human_approved`, `pr_url`).

---

## 2. Node 1: Sinkronisasi Repo & Scan Ganda (`clone_and_scan_node`)

Kodenya ada di [`SecurityAgentNodes.clone_and_scan_node`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L71-L234):

### A. Reset & Tarik Kode Terbaru (Idempotent)
Kalau repo sebelumnya sudah pernah di-clone di `work_dir`, sistem bersihin dulu sisa editan lama biar nggak tabrakan:
1. `git checkout -f <target_branch>` dan `git clean -fd`.
2. `git fetch` + `git reset --hard FETCH_HEAD` ke branch utama di GitHub supaya commit dari PR sebelumnya yang baru di-merge ikut kebawa.

### B. Dua Scanner yang Saling Mengisi
1. **SCA (Software Composition Analysis) — [`TrivyScanner`](file:///d:/projekanaja/security-auditing/agent-core/src/scanners/trivy.py)**
   - Menjalankan `trivy fs --format json --severity HIGH,CRITICAL --scanners vuln <target_dir>`.
   - Fokusnya ngecek **library pihak ketiga** di file manifest/lockfile (`package-lock.json`, `yarn.lock`, `composer.lock`, `requirements.txt`, `go.mod`).
   - Output utamanya: `package_name`, `installed_version`, dan `fixed_version`.
2. **SAST (Static Application Security Testing) — [`SemgrepScanner`](file:///d:/projekanaja/security-auditing/agent-core/src/scanners/semgrep.py)**
   - Menjalankan Semgrep pakai aturan keamanan OWASP + custom YAML (`semgrep-rules/custom-security-rules.yaml`).
   - Merapikan level bahaya (`ERROR` -> `CRITICAL`, `WARNING` -> `HIGH`, atau ambil dari `metadata.impact`) lalu memfilter `HIGH` dan `CRITICAL` saja.
   - Fokusnya ngecek **kode buatan developer sendiri** (SQL Injection, XSS, Command Injection, secret bocor) lengkap sama nomor baris (`line_start`, `line_end`) dan `code_snippet`.

---

## 3. Node 2: Reachability Triage (`reachability_triage_node`)

Keluhan paling umum dari pemakaian scanner otomatis adalah **alert fatigue**: Trivy sering ngelaporin puluhan CVE di library turunan (*nested dependency*) yang kodenya bahkan nggak pernah di-import sama aplikasi.

```mermaid
flowchart TD
    Input["Temuan VulnerabilityItem"] --> CheckSrc{"Sumber Scanner?"}
    CheckSrc -->|"semgrep (SAST)"| DirectReach["Langsung Reachable (First-party source code)"]
    CheckSrc -->|"trivy (SCA)"| CheckPkg{"package_name ada?"}
    CheckPkg -->|"Tidak"| DeadCode["Unreachable / Suppressed"]
    CheckPkg -->|"Ya"| StaticSearch["search_package_references: Cek manifest + regex import (JS/TS, Py, Go, PHP_NAMESPACE_MAP)"]
    StaticSearch --> HasRefs{"Ada referensi ditemukan?"}
    HasRefs -->|"0 referensi"| DeadCode
    HasRefs -->|"Ada (maks 15 ref)"| CheckLLM{"LLM Client aktif?"}
    CheckLLM -->|"Tidak"| ReachableFallback["Tandai Reachable (Static fallback)"]
    CheckLLM -->|"Ya"| LLMCheck["LLM check_reachability (5 snippet pertama)"]
    LLMCheck -->|"Error / Timeout LLM"| ReachableFallback
    LLMCheck -->|"true"| Actionable["Actionable (Masuk ke Patching)"]
    LLMCheck -->|"false"| DeadCode
    DirectReach --> Actionable
    ReachableFallback --> Actionable
```

Diimplementasikan di [`ReachabilityAnalyzer`](file:///d:/projekanaja/security-auditing/agent-core/src/triage/reachability.py#L13-L168):

1. **Temuan Semgrep (SAST)**: Karena masalahnya jelas nempel di kode aplikasi sendiri, `evaluate_vulnerability` langsung menandainya `is_reachable = True`.
2. **Temuan Trivy (SCA)**:
   - Fungsi `search_package_references(work_dir, package_name)` ngecek dua hal:
     1. Apakah nama paket tertulis langsung di root manifest (`composer.json`, `package.json`, `requirements.txt`).
     2. Apakah paket itu beneran di-import/dipakai di file kode sumber (`.js`, `.ts`, `.jsx`, `.tsx`, `.py`, `.go`, `.java`, `.rb`, `.php`, `.blade.php`), termasuk terjemahan namespace PHP lewat `PHP_NAMESPACE_MAP` (misal `laravel/framework` -> `Illuminate` / `Laravel`). Folder seperti `.git`, `node_modules`, `vendor`, `.venv`, `dist`, `build` dilewati.
   - Kalau sama sekali nggak ada yang pakai -> dicap **UNREACHABLE / DEAD CODE (Suppressed)**. Hemat token AI dan nggak bikin PR nggak penting.
   - Kalau ada yang pakai dan client AI aktif -> AI (`check_reachability`) baca 5 potongan kode teratas (`snippets[:5]`) buat mastiin lagi secara konteks. Kalau AI lagi timeout/error, sistem jatuh ke hasil deteksi statis (`True`) supaya temuan penting nggak kelewat.

---

## Bekal Jawaban Interview

- **Kenapa harus gabungin Trivy dan Semgrep?**
  Trivy jaga sisi luar (*third-party library* / supply-chain), sementara Semgrep jaga sisi dalam (*first-party code* buatan tim sendiri). Dua-duanya nutup permukaan serangan utama aplikasi.
- **Gimana caranya mengurangi false positive / spam alert?**
  Pertama, ambil `HIGH` dan `CRITICAL` saja. Kedua, lakukan **Reachability Triage**: cek statis apakah paketnya beneran di-import di source code, lalu konfirmasi ulang pakai AI sebelum lanjut bikin patch.
- **Kenapa pakai Pydantic (`SecurityAgentState`) di LangGraph?**
  Biar bentuk data yang pindah antar node konsisten dan tervalidasi, gampang disimpan ke kolom JSONB PostgreSQL, dan mencegah bug aneh saat state diputar di reflection loop.
