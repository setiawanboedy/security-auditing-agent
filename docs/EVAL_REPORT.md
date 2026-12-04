# AI Evaluation & Benchmark Report

- **Generated At**: `2026-12-04T07:36:38.386159+00:00`
- **Dataset Version**: `1.0.0` (10 Reachability + 8 Remediation cases)
- **Evaluation Mode**: `offline_deterministic`

> **Transparency Note**: In `offline_deterministic` mode, Reachability Triage executes the real `ReachabilityAnalyzer` across all 10 multi-language workspaces, and SAST Adversarial PoC verification executes real Red-to-Green exploit assertions against pre-patch vs post-patch code (exercising the LangGraph reflection retry progression). Run `python scripts/run_evals.py --mode live` with an active LLM provider to benchmark live model responses.

---

## Executive Summary KPIs

| Metric | Result | Notes |
| :--- | :--- | :--- |
| **Reachability Precision / Recall / F1** | `100.0%` / `100.0%` / `100.0%` | TP=5, TN=5, FP=0, FN=0 |
| **Dead-Code Token Savings** | `50.0%` (~`11000` tokens saved) | 5/10 unreachable dependencies suppressed before patching |
| **Remediation Pass@1** | `75.0%` (6/8) | First-attempt verified fixes |
| **Remediation Pass@3 (with Reflection)** | `100.0%` (8/8) | **+25.0% Reflection Lift** via error-guided retries |
| **SAST Adversarial PoC Fix Rate** | `100.0%` (6/6) | Red (pre-patch fail) -> Green (post-patch pass) |

---

## Suite A: Reachability Triage Results

| Case ID | Ecosystem | Package | Expected | Predicted | Outcome | Latency |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `reach-node-01` | `node` | `lodash` | `True` | `True` | **TP** | `4 ms` |
| `reach-node-02` | `node` | `nanoid` | `True` | `True` | **TP** | `2 ms` |
| `reach-node-03` | `node` | `tar` | `False` | `False` | **TN** | `2 ms` |
| `reach-node-04` | `node` | `minimist` | `False` | `False` | **TN** | `2 ms` |
| `reach-py-01` | `python` | `requests` | `True` | `True` | **TP** | `3 ms` |
| `reach-py-02` | `python` | `pyyaml` | `False` | `False` | **TN** | `2 ms` |
| `reach-py-03` | `python` | `jinja2` | `True` | `True` | **TP** | `2 ms` |
| `reach-php-01` | `php` | `laravel/framework` | `True` | `True` | **TP** | `3 ms` |
| `reach-php-02` | `php` | `monolog/monolog` | `False` | `False` | **TN** | `2 ms` |
| `reach-php-03` | `php` | `symfony/mailer` | `False` | `False` | **TN** | `2 ms` |

---

## Suite B: Remediation & Red-to-Green PoC Results

| Case ID | Category | Language | Target File | Pass@1 | Pass@3 | Attempt | Red -> Green Exit | Execution |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `rem-py-sqli` | `SAST` | `python` | `db_query.py` | `True` | `True` | `1` | `1 -> 0` | `runtime_executed` |
| `rem-py-cmdi` | `SAST` | `python` | `net_check.py` | `True` | `True` | `1` | `1 -> 0` | `runtime_executed` |
| `rem-py-traversal` | `SAST` | `python` | `file_loader.py` | `True` | `True` | `1` | `1 -> 0` | `runtime_executed` |
| `rem-py-eval` | `SAST` | `python` | `expr_eval.py` | `False` | `True` | `2` | `1 -> 0` | `runtime_executed` |
| `rem-py-secret` | `SAST` | `python` | `jwt_config.py` | `True` | `True` | `1` | `1 -> 0` | `runtime_executed` |
| `rem-node-xss` | `SAST` | `node` | `greeting.js` | `False` | `True` | `2` | `1 -> 0` | `runtime_executed` |
| `rem-node-sca-nanoid` | `SCA` | `node` | `package.json` | `True` | `True` | `1` | Manifest Verified | `manifest_check` |
| `rem-py-sca-urllib3` | `SCA` | `python` | `requirements.txt` | `True` | `True` | `1` | Manifest Verified | `manifest_check` |
