import os
import requests
import pytest

def test_live_n8n_approval_webhook():
    n8n_url = os.environ.get("N8N_WEBHOOK_URL", "http://n8n:5678/webhook")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "844224286")
    
    payload = {
        "repo_name": "presensi-api",
        "vuln_id": "CVE-2024-21538",
        "severity": "HIGH",
        "target_file": "package.json",
        "diff": "--- package.json\n+++ package.json\n@@ -10,3 +10,3 @@\n-  \"lodash\": \"4.17.20\"\n+  \"lodash\": \"4.17.21\"",
        "is_verified": True,
        "telegram_chat_id": chat_id,
    }
    
    endpoint = f"{n8n_url}/security-bot-approval"
    resp = requests.post(endpoint, json=payload, timeout=10)
    assert resp.status_code == 200, f"Expected 200 OK, got {resp.status_code}: {resp.text}"
    assert resp.json().get("message") == "Workflow was started"

