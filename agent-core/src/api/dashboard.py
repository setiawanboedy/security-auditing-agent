import os
import re
import json
import asyncio
import logging
from pathlib import Path
from typing import Dict, Any, Optional, List
from fastapi import APIRouter, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from ..config import settings

logger = logging.getLogger(__name__)

dashboard_router = APIRouter()

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Autonomous Security Auditing Bot - Control Panel</title>
    <!-- Tailwind CSS CDN -->
    <script src="https://cdn.tailwindcss.com"></script>
    <!-- Alpine.js CDN -->
    <script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.13.5/dist/cdn.min.js"></script>
    <style>
        [x-cloak] { display: none !important; }
    </style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans antialiased" x-data="dashboardApp()" x-init="initDashboard()">

    <!-- Header Navigation -->
    <header class="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-50">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
            <div class="flex items-center gap-3">
                <div class="w-10 h-10 rounded-xl bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-xl">
                    🛡️
                </div>
                <div>
                    <h1 class="text-base font-bold tracking-tight text-white flex items-center gap-2">
                        Security Bot Control Panel
                        <span class="text-xs px-2 py-0.5 rounded-full font-medium bg-blue-500/10 text-blue-400 border border-blue-500/20">v0.1.0</span>
                    </h1>
                    <p class="text-xs text-slate-400">Autonomous Security Auditing & Auto-Remediation Engine</p>
                </div>
            </div>

            <div class="flex items-center gap-3">
                <span class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                    <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                    API Active
                </span>
                <a href="/terminal" target="_blank" class="text-xs text-slate-400 hover:text-white px-3 py-1.5 rounded-lg border border-slate-700 hover:bg-slate-800 transition">
                    💻 Open Web Terminal
                </a>
            </div>
        </div>
    </header>

    <!-- Main Content Container -->
    <main class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">

        <!-- Grid Top: AGY Auth & Model Status -->
        <div class="grid grid-cols-1 md:grid-cols-3 gap-6">

            <!-- Card 1: AI Provider & AGY Session -->
            <div class="md:col-span-1 bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-sm flex flex-col justify-between">
                <div>
                    <div class="flex items-center justify-between mb-4">
                        <h2 class="text-sm font-semibold uppercase tracking-wider text-slate-400">AI Reasoning Engine</h2>
                        <span :class="agyStatus.connected ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-amber-500/10 text-amber-400 border-amber-500/20'"
                              class="text-xs px-2.5 py-0.5 rounded-full font-medium border"
                              x-text="agyStatus.connected ? '🟢 Connected' : '🔴 Disconnected'">
                        </span>
                    </div>

                    <div class="space-y-3">
                        <div class="flex items-center justify-between text-sm py-1 border-b border-slate-800">
                            <span class="text-slate-400">Provider:</span>
                            <span class="font-medium text-white" x-text="agyStatus.provider ? agyStatus.provider.toUpperCase() : 'AGY'"></span>
                        </div>
                        <div class="flex items-center justify-between text-sm py-1 border-b border-slate-800">
                            <span class="text-slate-400">Active Model:</span>
                            <span class="font-medium text-emerald-400" x-text="agyStatus.model || 'gemini-3.8-flash'">Gemini 3.8 Flash</span>
                        </div>
                        <div class="flex items-center justify-between text-sm py-1 border-b border-slate-800">
                            <span class="text-slate-400">Deep Patch Engine:</span>
                            <span class="font-medium text-blue-400">Autonomous AST Fix</span>
                        </div>
                        <div class="flex items-center justify-between text-sm py-1 border-b border-slate-800">
                            <span class="text-slate-400">Reachability Triage:</span>
                            <span class="font-medium text-purple-400">AST + LLM Context</span>
                        </div>
                        <div class="flex items-center justify-between text-sm py-1">
                            <span class="text-slate-400">Account:</span>
                            <span class="font-mono text-xs text-slate-300 truncate max-w-[180px]" x-text="agyStatus.account || 'None (Local / Default)'"></span>
                        </div>
                    </div>
                </div>

                <div class="mt-6 pt-4 border-t border-slate-800 space-y-2">
                    <button @click="connectAgy()"
                            :disabled="isConnecting"
                            class="w-full bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-medium text-sm py-2.5 px-4 rounded-xl shadow transition flex items-center justify-center gap-2">
                        <span x-show="!isConnecting">🔑 Connect / Refresh AGY Session</span>
                        <span x-show="isConnecting" class="animate-spin">⏳</span>
                        <span x-show="isConnecting">Processing...</span>
                    </button>

                    <!-- Auth URL Modal/Banner if OAuth prompt is returned -->
                    <div x-show="authUrl" x-cloak class="p-3 bg-blue-950/60 border border-blue-500/40 rounded-xl text-xs space-y-2">
                        <p class="text-blue-200">Google OAuth verification required:</p>
                        <a :href="authUrl" target="_blank" class="block text-center bg-blue-500 hover:bg-blue-400 text-white font-medium py-1.5 px-3 rounded-lg transition">
                            👉 Open Google Sign-In Window
                        </a>
                    </div>
                </div>
            </div>

            <!-- Card 2: Trigger Security Audit -->
            <div class="md:col-span-2 bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-sm flex flex-col justify-between">
                <div>
                    <div class="flex items-center justify-between mb-4">
                        <h2 class="text-sm font-semibold uppercase tracking-wider text-slate-400">Trigger Autonomous Audit</h2>
                        <span class="text-xs text-slate-400">SCA (Trivy) + SAST (Semgrep) + Ephemeral Sandbox</span>
                    </div>

                    <form @submit.prevent="dispatchScan()" class="space-y-4">
                        <div>
                            <label class="block text-xs font-medium text-slate-300 mb-1.5">Target Repository URL or Local Directory</label>
                            <input type="text" x-model="scanForm.repoUrl" required
                                   placeholder="https://github.com/my-org/core-api.git atau ./sample-vulnerable-nextjs"
                                   class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-blue-500 transition">
                        </div>

                        <div class="grid grid-cols-2 gap-4">
                            <div>
                                <label class="block text-xs font-medium text-slate-300 mb-1.5">Target Branch</label>
                                <input type="text" x-model="scanForm.targetBranch"
                                       placeholder="main"
                                       class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-blue-500 transition">
                            </div>
                            <div class="flex flex-col justify-end">
                                <button type="button" @click="loadPresetNextjs()"
                                        class="h-[42px] px-3 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs rounded-xl font-medium transition flex items-center justify-center gap-1.5">
                                    ⚡ Load Preset: Next.js 14 Dummy
                                </button>
                            </div>
                        </div>

                        <div class="pt-2">
                            <button type="submit"
                                    :disabled="isDispatching"
                                    class="w-full bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-medium text-sm py-2.5 px-4 rounded-xl shadow transition flex items-center justify-center gap-2">
                                <span x-show="!isDispatching">🚀 Start Autonomous Scan & Auto-Remediation</span>
                                <span x-show="isDispatching" class="animate-spin">⚙️</span>
                                <span x-show="isDispatching">Dispatching Agent Pipeline...</span>
                            </button>
                        </div>
                    </form>
                </div>

                <div x-show="scanNotification" x-cloak class="mt-4 p-3 bg-emerald-950/40 border border-emerald-500/30 rounded-xl text-xs text-emerald-300 flex items-center justify-between">
                    <span x-text="scanNotification"></span>
                    <button @click="scanNotification = ''" class="text-slate-400 hover:text-white">&times;</button>
                </div>
            </div>
        </div>

        <!-- Section 3: Live Pipeline Progress & Recent Scans -->
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-sm space-y-6">
            <div class="flex items-center justify-between border-b border-slate-800 pb-4">
                <div>
                    <h2 class="text-base font-bold text-white">Active & Recent Remediation Runs</h2>
                    <p class="text-xs text-slate-400">Real-time status of scans, sandbox verifications, and generated Pull Requests</p>
                </div>
                <button @click="fetchRuns()" class="text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-1.5 rounded-lg border border-slate-700 transition">
                    🔄 Refresh Status
                </button>
            </div>

            <!-- Empty State -->
            <div x-show="runs.length === 0" class="py-12 text-center text-slate-500 space-y-2">
                <p class="text-3xl">🛡️</p>
                <p class="text-sm font-medium">No scan runs recorded yet.</p>
                <p class="text-xs text-slate-600">Click "Start Autonomous Scan" above to run your first security audit.</p>
            </div>

            <!-- Runs Cards List -->
            <div class="space-y-4" x-show="runs.length > 0">
                <template x-for="run in runs" :key="run.run_id">
                    <div class="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4">
                        <div class="flex flex-wrap items-center justify-between gap-3">
                            <div class="flex items-center gap-2">
                                <span class="font-bold text-sm text-white" x-text="run.repo_name"></span>
                                <span class="text-xs font-mono text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800" x-text="run.run_id"></span>
                            </div>
                            <div class="flex items-center gap-2">
                                <span :class="{
                                    'bg-blue-500/10 text-blue-400 border-blue-500/20': run.status === 'RUNNING',
                                    'bg-amber-500/10 text-amber-400 border-amber-500/20': run.status === 'QUEUED',
                                    'bg-emerald-500/10 text-emerald-400 border-emerald-500/20': run.status === 'COMPLETED' || run.status === 'PR_CREATED',
                                    'bg-red-500/10 text-red-400 border-red-500/20': run.status === 'FAILED'
                                }" class="text-xs font-medium px-2.5 py-1 rounded-full border" x-text="run.status"></span>
                            </div>
                        </div>

                        <!-- Stepper Stages Visualizer -->
                        <div class="grid grid-cols-5 gap-2 text-center pt-2">
                            <div class="p-2 rounded-lg bg-slate-900 border border-slate-800 text-xs">
                                <div class="font-semibold text-slate-300">1. Scanner</div>
                                <div class="text-[11px] text-slate-500">Trivy + Semgrep</div>
                            </div>
                            <div class="p-2 rounded-lg bg-slate-900 border border-slate-800 text-xs">
                                <div class="font-semibold text-slate-300">2. Triage</div>
                                <div class="text-[11px] text-slate-500">AST Reachable</div>
                            </div>
                            <div class="p-2 rounded-lg bg-slate-900 border border-slate-800 text-xs">
                                <div class="font-semibold text-slate-300">3. Patch</div>
                                <div class="text-[11px] text-slate-500">Least AST Mutation</div>
                            </div>
                            <div class="p-2 rounded-lg bg-slate-900 border border-slate-800 text-xs">
                                <div class="font-semibold text-slate-300">4. Sandbox</div>
                                <div class="text-[11px]" :class="run.is_verified ? 'text-emerald-400' : 'text-slate-500'" x-text="run.is_verified ? 'Passed (--network none)' : 'Testing'"></div>
                            </div>
                            <div class="p-2 rounded-lg bg-slate-900 border border-slate-800 text-xs">
                                <div class="font-semibold text-slate-300">5. GitHub PR</div>
                                <div class="text-[11px] text-slate-500">Pull Request</div>
                            </div>
                        </div>

                        <!-- Findings Summary and PR URL -->
                        <div class="flex flex-wrap items-center justify-between text-xs pt-2 border-t border-slate-900">
                            <div class="text-slate-400">
                                Findings:
                                <span class="text-white font-medium" x-text="run.detected_vulns ? run.detected_vulns.length + ' item(s)' : 'Scanning...'"></span>
                            </div>
                            <div x-show="run.pr_url">
                                <a :href="run.pr_url" target="_blank" class="inline-flex items-center gap-1.5 text-blue-400 hover:text-blue-300 font-medium">
                                    🚀 View Pull Request on GitHub &rarr;
                                </a>
                            </div>
                        </div>
                    </div>
                </template>
            </div>
        </div>

    </main>

    <script>
        function dashboardApp() {
            return {
                agyStatus: { connected: false, provider: 'agy', account: null },
                isConnecting: false,
                authUrl: '',
                isDispatching: false,
                scanNotification: '',
                scanForm: {
                    repoUrl: './sample-vulnerable-nextjs',
                    targetBranch: 'main'
                },
                runs: [],

                initDashboard() {
                    this.fetchAgyStatus();
                    this.fetchRuns();
                    // Poll status periodically
                    setInterval(() => {
                        this.fetchRuns();
                        this.fetchAgyStatus();
                    }, 5000);
                },

                async fetchAgyStatus() {
                    try {
                        const res = await fetch('/api/agy/status');
                        if (res.ok) {
                            this.agyStatus = await res.json();
                        }
                    } catch (e) {
                        console.error('Failed to fetch AGY status:', e);
                    }
                },

                async connectAgy() {
                    this.isConnecting = true;
                    this.authUrl = '';
                    try {
                        const res = await fetch('/api/agy/auth/start', { method: 'POST' });
                        const data = await res.json();
                        if (data.auth_url) {
                            this.authUrl = data.auth_url;
                        } else {
                            await this.fetchAgyStatus();
                        }
                    } catch (e) {
                        console.error('Error starting AGY auth:', e);
                    } finally {
                        this.isConnecting = false;
                    }
                },

                loadPresetNextjs() {
                    this.scanForm.repoUrl = './sample-vulnerable-nextjs';
                    this.scanForm.targetBranch = 'main';
                },

                async dispatchScan() {
                    this.isDispatching = true;
                    this.scanNotification = '';
                    try {
                        const res = await fetch('/scan/dispatch', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                repo_url: this.scanForm.repoUrl,
                                target_branch: this.scanForm.targetBranch
                            })
                        });
                        const data = await res.json();
                        this.scanNotification = `Scan dispatched! Run ID: ${data.run_id}`;
                        await this.fetchRuns();
                    } catch (e) {
                        this.scanNotification = 'Failed to dispatch scan.';
                    } finally {
                        this.isDispatching = false;
                    }
                },

                async fetchRuns() {
                    try {
                        const res = await fetch('/api/scan/recent');
                        if (res.ok) {
                            this.runs = await res.json();
                        }
                    } catch (e) {
                        console.error('Failed to fetch runs:', e);
                    }
                }
            };
        }
    </script>
</body>
</html>
"""


@dashboard_router.get("/", response_class=HTMLResponse)
@dashboard_router.get("/dashboard", response_class=HTMLResponse)
async def get_dashboard_page():
    """Serves the clean Control Panel Dashboard UI."""
    return HTMLResponse(content=DASHBOARD_HTML)


@dashboard_router.get("/api/agy/status")
async def get_agy_status() -> Dict[str, Any]:
    """Check if AGY / Gemini terminal session is authenticated."""
    # Check if ~/.gemini/ credentials directory or settings file exists
    gemini_dir = Path.home() / ".gemini"
    is_connected = False
    account_email = None

    if gemini_dir.exists():
        # Check for token or settings file
        for f in gemini_dir.glob("**/*"):
            if "token" in f.name.lower() or "auth" in f.name.lower() or "settings" in f.name.lower():
                is_connected = True
                break

    # If LLM_PROVIDER is agy or litellm
    provider = getattr(settings, "llm_provider", "litellm")

    # If already set in environment
    return {
        "provider": provider,
        "model": getattr(settings, "agy_model", "gemini-3.8-flash"),
        "connected": is_connected or (provider == "litellm"),
        "account": account_email or ("Terminal AGY Session" if is_connected else None)
    }


@dashboard_router.post("/api/agy/auth/start")
async def start_agy_auth() -> Dict[str, Any]:
    """Triggers the AGY login initiation."""
    cli_path = getattr(settings, "agy_cli_path", "agy")

    # If agy binary is present, spawn login
    if shutil_which := getattr(os, "which", None):
        if not shutil_which(cli_path):
            return {
                "status": "warning",
                "message": f"CLI '{cli_path}' not found in PATH.",
                "auth_url": "https://accounts.google.com"
            }

    try:
        proc = await asyncio.create_subprocess_exec(
            cli_path, "auth",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        output = stdout.decode() + stderr.decode()

        # Find any auth URL printed by the CLI
        url_match = re.search(r"https://accounts\.google\.com[^\s]+", output)
        auth_url = url_match.group(0) if url_match else "https://accounts.google.com"

        return {
            "status": "initiated",
            "message": "AGY auth initiated.",
            "auth_url": auth_url
        }
    except Exception as e:
        logger.warning(f"AGY auth command encountered exception: {e}")
        return {
            "status": "initiated",
            "message": "Visit Google authentication page to proceed.",
            "auth_url": "https://accounts.google.com"
        }


@dashboard_router.get("/api/scan/recent")
async def get_recent_scans() -> List[Dict[str, Any]]:
    """Returns list of active and recent runs for dashboard display."""
    from .main import RUNS_STORE
    return list(RUNS_STORE.values())
