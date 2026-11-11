import httpx
import asyncio

async def test_qa():
    # 1. Test Agent Core from internal network
    async with httpx.AsyncClient(timeout=5.0) as client:
        res1 = await client.get("http://localhost:8000/health")
        print("Agent Core Health:", res1.status_code, res1.json())

        # 2. Test n8n from Agent Core
        res2 = await client.get("http://n8n:5678/")
        print("n8n Web Status:", res2.status_code)

        # 3. Test Scan Dispatch
        dispatch_res = await client.post("http://localhost:8000/scan/dispatch", json={
            "repo_url": "https://github.com/mock-org/n8n-qa-test.git",
            "target_branch": "main"
        })
        print("Scan Dispatch Result:", dispatch_res.status_code, dispatch_res.json())

        run_id = dispatch_res.json().get("run_id")
        status_res = await client.get(f"http://localhost:8000/scan/status/{run_id}")
        print("Scan Status Check:", status_res.status_code, status_res.json().get("status"))

        # 4. Test n8n callback endpoint
        callback_res = await client.post("http://localhost:8000/remediate/callback", json={
            "run_id": run_id,
            "vuln_id": "CVE-2024-TEST",
            "approved": False,
            "feedback": "Automated QA reject test"
        })
        print("Remediate Callback Result:", callback_res.status_code, callback_res.json())

if __name__ == "__main__":
    asyncio.run(test_qa())

