# Langkah 2: LangGraph State Machine, Scanners & Reachability Triage

## 1. Mengapa Memilih LangGraph State Machine?

Pipeline audit tidak cocok dijalankan sebagai skrip prosedural satu arah (*linear chain*) karena proses patching kode sifatnya **iteratif dan kondisional**:
- Jika tidak ada kerentanan ditemukan, pipeline harus langsung berhenti (*early exit*) tanpa memanggil LLM atau membuat PR.
- Jika semua kerentanan ternyata *dead code* (tidak dipakai aplikasi), pipeline juga harus berhenti.
- Jika hasil patch LLM membuat unit test atau build gagal, alur harus **berputar kembali** ke node pembuat patch sambil membawa `stderr` kegagalan test (*cyclic reflection loop*).

Orkestrasi 7 node didefinisikan pada [`workflow.py`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/workflow.py):

```mermaid
flowchart TD
    START(("START")) --> CloneScan["1. clone_and_scan"]
    CloneScan -->|"detected_vulns > 0"| Triage["2. reachability_triage"]
    CloneScan -->|"detected_vulns == 0"| ENDNode(("END"))
    Triage -->|"active_vuln != None"| Patch["3. patch_generation"]
    Triage -->|"active_vuln == None"| ENDNode
    Patch --> Sandbox["4. sandbox_verification"]
    Sandbox -->|"is_verified == True"| Approval["6. human_approval"]
    Sandbox -->|"gagal & retry_count < max_retries"| Reflect["5. reflection_and_retry"]
    Sandbox -->|"gagal & retry habis"| ENDNode
    Reflect --> Patch
    Approval -->|"human_approved == True"| PR["7. pr_delivery"]
    Approval -->|"menunggu / ditolak"| ENDNode
    PR --> ENDNode
```

Seluruh data antar-node mengalir lewat objek Pydantic [`SecurityAgentState`](file:///d:/projekanaja/security-auditing/agent-core/src/schemas/state.py#L34-L52) yang mencatat `work_dir`, `detected_vulns`, `active_vuln`, `remediated_vulns`, `generated_diff`, `test_output`, `retry_count`, `is_verified`, `sandbox_skipped`, `human_approved`, dan `pr_url`.

---

## 2. Node 1: Workspace Sync & Dual Scanning (`clone_and_scan_node`)

Diimplementasikan pada [`SecurityAgentNodes.clone_and_scan_node`](file:///d:/projekanaja/security-auditing/agent-core/src/graph/nodes.py#L71-L234):

### A. Sinkronisasi Git yang Idempotent
Jika `work_dir` sudah pernah di-clone sebelumnya, agent tidak langsung mem-patch kondisi kotor:
1. `git checkout -f <target_branch>` dan `git clean -fd` untuk membuang sisa perubahan sebelumnya.
2. `git fetch` + `git reset --hard FETCH_HEAD` ke remote branch (menggunakan token `GITHUB_TOKEN` bila tersedia) agar commit dari PR sebelumnya yang baru di-merge ikut tertarik.

### B. Dua Jenis Scanner yang Saling Melengkapi
1. **SCA (Software Composition Analysis) — [`TrivyScanner`](file:///d:/projekanaja/security-auditing/agent-core/src/scanners/trivy.py)**
   - Menjalankan `trivy fs --format json --severity HIGH,CRITICAL --scanners vuln <target_dir>`.
   - Fokus pada **library/dependency pihak ketiga** (`package-lock.json`, `yarn.lock`, `composer.lock`, `requirements.txt`, `go.mod`).
   - Menghasilkan `package_name`, `installed_version`, dan `fixed_version`.
2. **SAST (Static Application Security Testing) — [`SemgrepScanner`](file:///d:/projekanaja/security-auditing/agent-core/src/scanners/semgrep.py)**
   - Menjalankan Semgrep dengan rule OWASP/security rules + custom YAML (`semgrep-rules/custom-security-rules.yaml`).
   - Menormalisasi severity (`ERROR` -> `CRITICAL`, `WARNING` -> `HIGH`, atau memakai `metadata.impact`) dan hanya menyaring temuan `HIGH` dan `CRITICAL`.
   - Fokus pada **celah di kode aplikasi sendiri** (SQL Injection, XSS, Command Injection, hard-coded secrets) lengkap dengan `line_start`, `line_end`, dan `code_snippet`.

---

## 3. Node 2: Reachability Triage (`reachability_triage_node`)

Masalah terbesar scanner keamanan di proyek nyata adalah **alert fatigue**: Trivy sering melaporkan puluhan CVE pada library transif (*nested dependencies*) yang kodenya bahkan tidak pernah di-import atau dijalankan oleh aplikasi.

Diimplementasikan di [`ReachabilityAnalyzer`](file:///d:/projekanaja/security-auditing/agent-core/src/triage/reachability.py#L13-L168):

1. **Temuan Semgrep (SAST)**: Karena temuan berasal langsung dari file sumber aplikasi, `evaluate_vulnerability` langsung menandainya `is_reachable = True`.
2. **Temuan Trivy (SCA)**:
   - Fungsi `search_package_references(work_dir, package_name)` memeriksa dua hal:
     1. Apakah package dideklarasikan langsung pada root manifest (`composer.json`, `package.json`, `requirements.txt`).
     2. Apakah package benar-benar di-import/dipakai di file kode sumber (`.js`, `.ts`, `.jsx`, `.tsx`, `.py`, `.go`, `.java`, `.rb`, `.php`, `.blade.php`), termasuk pemetaan namespace PHP lewat `PHP_NAMESPACE_MAP` (misalnya `laravel/framework` -> `Illuminate` / `Laravel`). Direktori non-sumber seperti `.git`, `node_modules`, `vendor`, `.venv`, `dist`, `build` diabaikan.
   - Jika tidak ada referensi sama sekali -> ditandai **UNREACHABLE / DEAD CODE (Suppressed)** sehingga menghemat biaya token LLM dan menghindari PR tidak perlu.
   - Jika ditemukan referensi dan client LLM tersedia -> LLM (`check_reachability`) menganalisis potongan kode (`snippets[:5]`) untuk konfirmasi kontekstual apakah kode rentan tersebut benar-benar *reachable*. Jika LLM gagal dihubungi, sistem melakukan *graceful fallback* ke hasil deteksi statis (`True`).

---

## Poin Kunci untuk Menjawab Pertanyaan Interview

- **Kenapa menggabungkan Trivy dan Semgrep?**
  Trivy menutup celah *supply-chain / third-party libraries* (SCA), sedangkan Semgrep menutup kerentanan logika pada *first-party code* (SAST). Keduanya mencakup dua permukaan serangan utama aplikasi modern.
- **Bagaimana cara sistem menghindari false positive / alert fatigue?**
  Pertama, membatasi severity pada `HIGH` dan `CRITICAL`. Kedua, melakukan **Reachability Triage**: memverifikasi apakah package bermasalah benar-benar di-import di codebase secara statis lalu dikonfirmasi LLM sebelum membuat patch.
- **Mengapa pakai Pydantic (`SecurityAgentState`) di LangGraph?**
  Menjamin *type safety* dan validasi skema state yang bergerak antar-node, memudahkan serialisasi ke PostgreSQL JSONB, serta mencegah bug silent akibat field hilang saat loop reflection berjalan.

