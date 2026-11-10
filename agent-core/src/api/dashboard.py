import os
import re
import json
import asyncio
import logging
from pathlib import Path
from typing import Dict, Any, Optional, List
from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from ..config import settings
from .store import RUNS_STORE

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
        /* GitHub Actions Dark Terminal styling */
        .terminal-scroll::-webkit-scrollbar {
            width: 8px;
            height: 8px;
        }
        .terminal-scroll::-webkit-scrollbar-track {
            background: #0d1117;
        }
        .terminal-scroll::-webkit-scrollbar-thumb {
            background: #30363d;
            border-radius: 4px;
        }
        .terminal-scroll::-webkit-scrollbar-thumb:hover {
            background: #8b949e;
        }
    </style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans antialiased" x-data="dashboardApp()" x-init="initDashboard()">

    <!-- Header Navigation -->
    <header class="border-b border-slate-800 bg-slate-900/90 backdrop-blur sticky top-0 z-50">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
            <div class="flex items-center gap-3">
                <div class="w-10 h-10 rounded-xl bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-xl">
                    🛡️
                </div>
                <div>
                    <h1 class="text-base font-bold tracking-tight text-white flex items-center gap-2">
                        Security Bot Control Panel
                        <span class="text-xs px-2 py-0.5 rounded-full font-medium bg-blue-500/10 text-blue-400 border border-blue-500/20">v0.2.0</span>
                    </h1>
                    <p class="text-xs text-slate-400">LangGraph Pipeline &bull; Gemini 3.8 Flash &bull; Ephemeral Sandbox</p>
                </div>
            </div>

            <div class="flex items-center gap-3">
                <span class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                    <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                    Agent Core Active
                </span>
                <a href="/terminal" target="_blank" class="text-xs text-slate-300 hover:text-white px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800/60 hover:bg-slate-800 transition flex items-center gap-1.5">
                    <span>💻</span> Web Terminal
                </a>
            </div>
        </div>
    </header>

    <!-- Main Content Container -->
    <main class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">

        <!-- Grid Top: GitHub Status, AGY Auth, & Architecture Specs -->
        <div class="grid grid-cols-1 md:grid-cols-3 gap-6">

            <!-- Card 1: GitHub Account Integration -->
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm flex flex-col justify-between">
                <div>
                    <div class="flex items-center justify-between mb-3">
                        <div class="flex items-center gap-2">
                            <span class="text-lg">🐙</span>
                            <h2 class="text-sm font-semibold uppercase tracking-wider text-slate-400">GitHub Connection</h2>
                        </div>
                        <span :class="githubStatus.connected ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-slate-800 text-slate-400 border-slate-700'"
                              class="text-xs px-2.5 py-0.5 rounded-full font-medium border"
                              x-text="githubStatus.connected ? 'Connected' : 'Not Connected'">
                        </span>
                    </div>

                    <!-- Connected State -->
                    <template x-if="githubStatus.connected">
                        <div class="space-y-3">
                            <div class="flex items-center gap-3 p-3 bg-slate-950/60 rounded-xl border border-slate-800">
                                <img :src="githubStatus.avatar_url || 'https://github.githubassets.com/images/modules/logos_page/GitHub-Mark.png'"
                                     class="w-11 h-11 rounded-full ring-2 ring-emerald-500/40" alt="GitHub Avatar">
                                <div class="overflow-hidden">
                                    <div class="font-bold text-sm text-white truncate" x-text="githubStatus.name || githubStatus.username"></div>
                                    <a :href="githubStatus.html_url" target="_blank" class="text-xs text-blue-400 hover:underline font-mono truncate block" x-text="'@' + githubStatus.username"></a>
                                </div>
                            </div>
                            <div class="grid grid-cols-2 gap-2 text-xs">
                                <div class="bg-slate-950/40 p-2 rounded-lg border border-slate-800/80 text-center">
                                    <div class="text-slate-400">Public Repos</div>
                                    <div class="font-bold text-white text-sm" x-text="githubStatus.public_repos || 0"></div>
                                </div>
                                <div class="bg-slate-950/40 p-2 rounded-lg border border-slate-800/80 text-center">
                                    <div class="text-slate-400">Private Repos</div>
                                    <div class="font-bold text-emerald-400 text-sm" x-text="githubStatus.total_private_repos || 0"></div>
                                </div>
                            </div>
                        </div>
                    </template>

                    <!-- Disconnected State -->
                    <template x-if="!githubStatus.connected">
                        <div class="py-4 text-center space-y-2">
                            <div class="w-12 h-12 mx-auto rounded-full bg-slate-800 flex items-center justify-center text-2xl text-slate-500">
                                🐙
                            </div>
                            <p class="text-xs text-slate-400">Connect your GitHub Personal Access Token (PAT) to pick repositories and deliver automated fix Pull Requests.</p>
                        </div>
                    </template>
                </div>

                <div class="mt-4 pt-3 border-t border-slate-800 flex items-center gap-2">
                    <button @click="showTokenModal = true"
                            class="flex-1 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium py-2 px-3 rounded-xl border border-slate-700 transition flex items-center justify-center gap-1.5">
                        <span x-text="githubStatus.connected ? '⚙️ Manage Token' : '🔑 Connect with GitHub'"></span>
                    </button>
                    <button x-show="githubStatus.connected" @click="disconnectGithub()"
                            class="bg-red-950/30 hover:bg-red-900/40 text-red-400 text-xs py-2 px-2.5 rounded-xl border border-red-900/40 transition" title="Disconnect GitHub">
                        ✕
                    </button>
                </div>
            </div>

            <!-- Card 2: AI Reasoning Engine & AGY Session -->
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm flex flex-col justify-between">
                <div>
                    <div class="flex items-center justify-between mb-3">
                        <div class="flex items-center gap-2">
                            <span class="text-lg">⚡</span>
                            <h2 class="text-sm font-semibold uppercase tracking-wider text-slate-400">AI Reasoning Engine</h2>
                        </div>
                        <span :class="agyStatus.connected ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-amber-500/10 text-amber-400 border-amber-500/20'"
                              class="text-xs px-2.5 py-0.5 rounded-full font-medium border"
                              x-text="agyStatus.connected ? '🟢 Active' : '🟡 Standby'">
                        </span>
                    </div>

                    <div class="space-y-2.5 text-xs">
                        <div class="flex items-center justify-between py-1 border-b border-slate-800/80">
                            <span class="text-slate-400">Provider:</span>
                            <span class="font-medium text-white uppercase" x-text="agyStatus.provider || 'AGY'"></span>
                        </div>
                        <div class="flex items-center justify-between py-1 border-b border-slate-800/80">
                            <span class="text-slate-400">Model:</span>
                            <span class="font-semibold text-emerald-400" x-text="agyStatus.model || 'gemini-3.8-flash'">Gemini 3.8 Flash</span>
                        </div>
                        <div class="flex items-center justify-between py-1 border-b border-slate-800/80">
                            <span class="text-slate-400">Patching:</span>
                            <span class="font-medium text-blue-400">Least AST Mutation</span>
                        </div>
                        <div class="flex items-center justify-between py-1">
                            <span class="text-slate-400">AGY OAuth Session:</span>
                            <span class="font-mono text-[11px] text-slate-300 truncate max-w-[150px]" x-text="agyStatus.account || 'Active (~/.gemini)'"></span>
                        </div>
                    </div>
                </div>

                <div class="mt-4 pt-3 border-t border-slate-800">
                    <button @click="connectAgy()"
                            :disabled="isConnectingAgy"
                            class="w-full bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-medium text-xs py-2 px-3 rounded-xl shadow transition flex items-center justify-center gap-1.5">
                        <span x-show="!isConnectingAgy">🔄 Refresh AGY / Gemini Session</span>
                        <span x-show="isConnectingAgy" class="animate-spin">⏳</span>
                        <span x-show="isConnectingAgy">Connecting...</span>
                    </button>
                    <!-- OAuth banner if needed -->
                    <div x-show="authUrl" x-cloak class="mt-2 p-2 bg-blue-950/60 border border-blue-500/40 rounded-lg text-xs space-y-1">
                        <p class="text-blue-200">Google OAuth verification required:</p>
                        <a :href="authUrl" target="_blank" class="block text-center bg-blue-500 hover:bg-blue-400 text-white py-1 px-2 rounded font-medium">
                            👉 Open Sign-In Window
                        </a>
                    </div>
                </div>
            </div>

            <!-- Card 3: Security & Sandbox Guardrails -->
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm flex flex-col justify-between">
                <div>
                    <div class="flex items-center justify-between mb-3">
                        <div class="flex items-center gap-2">
                            <span class="text-lg">🔒</span>
                            <h2 class="text-sm font-semibold uppercase tracking-wider text-slate-400">Security Architecture</h2>
                        </div>
                        <span class="text-xs px-2.5 py-0.5 rounded-full font-medium bg-purple-500/10 text-purple-400 border border-purple-500/20">
                            Zero-Exfil
                        </span>
                    </div>

                    <div class="space-y-2 text-xs">
                        <div class="p-2 rounded-lg bg-slate-950/50 border border-slate-800/80">
                            <div class="font-medium text-slate-300 flex items-center gap-1.5">
                                <span class="text-emerald-400">✓</span> Ephemeral Docker Sandbox
                            </div>
                            <p class="text-[11px] text-slate-500 mt-0.5">Tests execute with <code class="text-amber-300">--network none</code> to prevent token & credential leaks.</p>
                        </div>
                        <div class="p-2 rounded-lg bg-slate-950/50 border border-slate-800/80">
                            <div class="font-medium text-slate-300 flex items-center gap-1.5">
                                <span class="text-purple-400">✓</span> AST Reachability Triage
                            </div>
                            <p class="text-[11px] text-slate-500 mt-0.5">Filters out dead dependencies before triggering LLM patch engineering.</p>
                        </div>
                    </div>
                </div>

                <div class="mt-4 pt-3 border-t border-slate-800 text-[11px] text-slate-400 flex items-center justify-between">
                    <span>Scanners: Trivy + Semgrep</span>
                    <span class="text-emerald-400 font-medium">Ready</span>
                </div>
            </div>

        </div>

        <!-- Section 2: Trigger Autonomous Audit Form with Repo Selector -->
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-sm">
            <div class="flex flex-wrap items-center justify-between gap-3 mb-5 border-b border-slate-800 pb-4">
                <div>
                    <h2 class="text-base font-bold text-white flex items-center gap-2">
                        <span>🚀</span> Trigger Autonomous Audit & Security Scan
                    </h2>
                    <p class="text-xs text-slate-400">Select a connected GitHub repository or provide a repository URL for end-to-end vulnerability triage & remediation</p>
                </div>

                <!-- Tabs: GitHub Repos vs Custom URL -->
                <div class="flex items-center bg-slate-950 p-1 rounded-xl border border-slate-800 text-xs">
                    <button type="button"
                            @click="sourceTab = 'github'"
                            :class="sourceTab === 'github' ? 'bg-blue-600 text-white font-medium' : 'text-slate-400 hover:text-white'"
                            class="px-3 py-1.5 rounded-lg transition flex items-center gap-1.5">
                        <span>🐙</span> GitHub Repos
                        <span x-show="githubRepos.length > 0" class="text-[10px] bg-blue-800/70 px-1.5 py-0.2 rounded-full" x-text="githubRepos.length"></span>
                    </button>
                    <button type="button"
                            @click="sourceTab = 'custom'"
                            :class="sourceTab === 'custom' ? 'bg-blue-600 text-white font-medium' : 'text-slate-400 hover:text-white'"
                            class="px-3 py-1.5 rounded-lg transition flex items-center gap-1.5">
                        <span>⚙️</span> Custom URL / Local Preset
                    </button>
                </div>
            </div>

            <form @submit.prevent="dispatchScan()" class="space-y-4">

                <!-- GitHub Repo Selector View -->
                <div x-show="sourceTab === 'github'" x-cloak class="space-y-3">
                    <template x-if="!githubStatus.connected">
                        <div class="p-6 bg-slate-950/70 border border-slate-800 rounded-xl text-center space-y-3">
                            <p class="text-sm text-slate-300 font-medium">Connect your GitHub account to load your repositories.</p>
                            <button type="button" @click="showTokenModal = true"
                                    class="bg-blue-600 hover:bg-blue-500 text-white font-medium text-xs py-2 px-4 rounded-xl transition">
                                🔑 Enter GitHub Personal Access Token
                            </button>
                        </div>
                    </template>

                    <template x-if="githubStatus.connected">
                        <div class="space-y-3">
                            <!-- Search & Repo Selection Row -->
                            <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
                                <div class="md:col-span-1">
                                    <label class="block text-xs font-medium text-slate-300 mb-1">Filter Repositories</label>
                                    <input type="text" x-model="repoFilter"
                                           placeholder="Search repositories..."
                                           class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500 transition">
                                </div>
                                <div class="md:col-span-2">
                                    <label class="block text-xs font-medium text-slate-300 mb-1">Choose Repository to Audit</label>
                                    <div class="relative">
                                        <select x-model="selectedRepoUrl" @change="onRepoSelect()"
                                                class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500 transition cursor-pointer appearance-none">
                                            <option value="">-- Choose a repository --</option>
                                            <template x-for="r in filteredRepos" :key="r.id">
                                                <option :value="r.clone_url" x-text="(r.private ? '🔒 ' : '🌐 ') + r.full_name + (r.language ? ' (' + r.language + ')' : '')"></option>
                                            </template>
                                        </select>
                                        <div class="pointer-events-none absolute inset-y-0 right-0 flex items-center px-3 text-slate-400">
                                            ▼
                                        </div>
                                    </div>
                                </div>
                            </div>

                            <!-- Selected Repo Preview Banner -->
                            <div x-show="selectedRepoUrl" class="p-3 bg-blue-950/20 border border-blue-500/20 rounded-xl flex items-center justify-between text-xs">
                                <div class="flex items-center gap-2 truncate">
                                    <span class="text-blue-400 font-semibold">Target:</span>
                                    <span class="font-mono text-slate-200 truncate" x-text="selectedRepoUrl"></span>
                                </div>
                                <button type="button" @click="fetchGithubRepos()" class="text-slate-400 hover:text-white text-xs underline">
                                    Refresh list
                                </button>
                            </div>
                        </div>
                    </template>
                </div>

                <!-- Custom URL / Local Preset View -->
                <div x-show="sourceTab === 'custom'" class="space-y-3">
                    <div>
                        <label class="block text-xs font-medium text-slate-300 mb-1.5">Repository URL or Local Directory</label>
                        <input type="text" x-model="scanForm.repoUrl" required
                               placeholder="https://github.com/my-org/core-api.git atau ./sample-vulnerable-nextjs"
                               class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-blue-500 transition">
                    </div>
                </div>

                <!-- Branch & Quick Preset Row -->
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1">
                    <div class="md:col-span-1">
                        <label class="block text-xs font-medium text-slate-300 mb-1.5">Target Branch</label>
                        <input type="text" x-model="scanForm.targetBranch"
                               placeholder="main"
                               class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2 text-sm text-white focus:outline-none focus:border-blue-500 transition">
                    </div>
                    <div class="md:col-span-2 flex items-end gap-3">
                        <button type="button" @click="loadPresetNextjs()"
                                class="h-[40px] px-3.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs rounded-xl font-medium transition flex items-center gap-1.5">
                            ⚡ Quick Preset: Next.js 14 Dummy
                        </button>
                        <button type="submit"
                                :disabled="isDispatching || !scanForm.repoUrl"
                                class="flex-1 h-[40px] bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-medium text-sm px-4 rounded-xl shadow transition flex items-center justify-center gap-2">
                            <span x-show="!isDispatching">🚀 Run Full Autonomous Audit & Fix</span>
                            <span x-show="isDispatching" class="animate-spin">⚙️</span>
                            <span x-show="isDispatching">Dispatching Agent Pipeline...</span>
                        </button>
                    </div>
                </div>
            </form>

            <div x-show="scanNotification" x-cloak class="mt-4 p-3 bg-emerald-950/40 border border-emerald-500/30 rounded-xl text-xs text-emerald-300 flex items-center justify-between">
                <span x-text="scanNotification"></span>
                <button @click="scanNotification = ''" class="text-slate-400 hover:text-white">&times;</button>
            </div>
        </div>

        <!-- Section 3: GitHub Actions Style Real-Time Step Pipeline & Terminal Logs -->
        <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-sm space-y-6">
            <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
                <div>
                    <h2 class="text-base font-bold text-white flex items-center gap-2">
                        <span>📋</span> Pipeline Execution & Real-Time Logs
                    </h2>
                    <p class="text-xs text-slate-400">Live step progress with expandable execution logs formatted like GitHub Actions</p>
                </div>
                <div class="flex items-center gap-2">
                    <span x-show="activeRun && activeRun.status === 'RUNNING'" class="flex items-center gap-1.5 text-xs text-blue-400">
                        <span class="w-2 h-2 rounded-full bg-blue-400 animate-ping"></span> Live Streaming
                    </span>
                    <button @click="fetchRuns()" class="text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-1.5 rounded-lg border border-slate-700 transition">
                        🔄 Refresh
                    </button>
                </div>
            </div>

            <!-- Empty State -->
            <div x-show="!activeRun" class="py-14 text-center text-slate-500 space-y-2">
                <p class="text-3xl">🛡️</p>
                <p class="text-sm font-medium">No audit pipeline runs yet.</p>
                <p class="text-xs text-slate-600">Select a repository above and click "Run Full Autonomous Audit & Fix".</p>
            </div>

            <!-- Active Run Details -->
            <div x-show="activeRun" class="space-y-5">

                <!-- Run Meta Header -->
                <div class="bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-slate-800 flex items-center justify-center text-sm font-bold text-white">
                            ⚙️
                        </div>
                        <div>
                            <div class="flex items-center gap-2">
                                <span class="font-bold text-sm text-white" x-text="activeRun ? activeRun.repo_name : ''"></span>
                                <span class="text-xs font-mono text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800" x-text="activeRun ? activeRun.run_id : ''"></span>
                                <span class="text-xs text-slate-500" x-text="activeRun ? 'branch: ' + activeRun.target_branch : ''"></span>
                            </div>
                            <div class="text-xs text-slate-400 mt-0.5 truncate max-w-lg" x-text="activeRun ? activeRun.repo_url : ''"></div>
                        </div>
                    </div>

                    <div class="flex items-center gap-2">
                        <!-- Status Badge -->
                        <span :class="{
                            'bg-blue-500/10 text-blue-400 border-blue-500/20': activeRun && activeRun.status === 'RUNNING',
                            'bg-amber-500/10 text-amber-400 border-amber-500/20': activeRun && activeRun.status === 'QUEUED',
                            'bg-emerald-500/10 text-emerald-400 border-emerald-500/20': activeRun && activeRun.status === 'COMPLETED',
                            'bg-red-500/10 text-red-400 border-red-500/20': activeRun && activeRun.status === 'FAILED'
                        }" class="text-xs font-semibold px-3 py-1 rounded-full border flex items-center gap-1.5">
                            <span x-show="activeRun && activeRun.status === 'RUNNING'" class="animate-spin">⟳</span>
                            <span x-show="activeRun && activeRun.status === 'COMPLETED'">✓</span>
                            <span x-show="activeRun && activeRun.status === 'FAILED'">✕</span>
                            <span x-text="activeRun ? activeRun.status : ''"></span>
                        </span>
                    </div>
                </div>

                <!-- Delivered Pull Request Banner -->
                <div x-show="activeRun && activeRun.pr_url" x-cloak
                     class="p-4 bg-emerald-950/40 border border-emerald-500/40 rounded-xl flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="text-2xl">🎉</div>
                        <div>
                            <div class="font-bold text-sm text-emerald-200">Pull Request Created & Verified!</div>
                            <div class="text-xs text-emerald-400">Sandbox tests passed under <code class="font-mono">--network none</code> isolation.</div>
                        </div>
                    </div>
                    <a :href="activeRun ? activeRun.pr_url : '#'" target="_blank"
                       class="bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-xs py-2 px-4 rounded-xl shadow transition flex items-center gap-1.5">
                        <span>🚀 View Pull Request on GitHub &rarr;</span>
                    </a>
                </div>

                <!-- GitHub Actions Style Accordion Steps -->
                <div class="space-y-2.5">
                    <template x-for="(step, index) in (activeRun ? activeRun.steps : [])" :key="step.id">
                        <div class="border border-slate-800 rounded-xl overflow-hidden bg-slate-950/80 transition">

                            <!-- Step Header (Click to Expand/Collapse) -->
                            <button type="button"
                                    @click="toggleStep(step.id)"
                                    class="w-full px-4 py-3 flex items-center justify-between text-left hover:bg-slate-900/60 transition">
                                <div class="flex items-center gap-3">
                                    <!-- Status Icon -->
                                    <div class="w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold"
                                         :class="{
                                             'bg-blue-500/20 text-blue-400 border border-blue-500/30': step.status === 'in_progress',
                                             'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30': step.status === 'completed',
                                             'bg-red-500/20 text-red-400 border border-red-500/30': step.status === 'failed',
                                             'bg-slate-800 text-slate-500 border border-slate-700': step.status === 'queued'
                                         }">
                                        <span x-show="step.status === 'in_progress'" class="animate-spin">⟳</span>
                                        <span x-show="step.status === 'completed'">✓</span>
                                        <span x-show="step.status === 'failed'">✕</span>
                                        <span x-show="step.status === 'queued'">○</span>
                                    </div>

                                    <div>
                                        <span class="text-xs font-semibold text-white" x-text="step.name"></span>
                                        <span x-show="step.status === 'in_progress'" class="text-[10px] text-blue-400 ml-2 animate-pulse">Running...</span>
                                    </div>
                                </div>

                                <div class="flex items-center gap-3">
                                    <span class="font-mono text-xs text-slate-400" x-text="step.duration"></span>
                                    <span class="text-xs text-slate-500 transform transition-transform"
                                          :class="isStepExpanded(step.id) ? 'rotate-180' : ''">
                                        ▼
                                    </span>
                                </div>
                            </button>

                            <!-- Step Body: Dark Terminal Log Viewer (#0d1117) -->
                            <div x-show="isStepExpanded(step.id)" x-cloak
                                 class="border-t border-slate-800/80 bg-[#0d1117] p-4 text-xs font-mono terminal-scroll max-h-72 overflow-y-auto space-y-1">

                                <template x-if="step.logs && step.logs.length > 0">
                                    <div class="space-y-1">
                                        <template x-for="(logLine, logIdx) in step.logs" :key="logIdx">
                                            <div class="leading-relaxed whitespace-pre-wrap break-all"
                                                 :class="{
                                                     'text-emerald-400': logLine.includes('[OK]') || logLine.startsWith('+'),
                                                     'text-red-400': logLine.includes('[ERROR]') || logLine.startsWith('-'),
                                                     'text-amber-300': logLine.includes('[WARN]'),
                                                     'text-blue-300': logLine.includes('[INFO]'),
                                                     'text-slate-300': !logLine.includes('[')
                                                 }"
                                                 x-text="logLine">
                                            </div>
                                        </template>
                                    </div>
                                </template>

                                <template x-if="!step.logs || step.logs.length === 0">
                                    <div class="text-slate-600 italic py-2">
                                        <span x-show="step.status === 'queued'">Waiting in queue for previous steps to complete...</span>
                                        <span x-show="step.status === 'in_progress'">Initializing step execution...</span>
                                        <span x-show="step.status === 'completed'">Step completed without log output.</span>
                                    </div>
                                </template>
                            </div>

                        </div>
                    </template>
                </div>

                <!-- Recent Runs Switcher (if more than 1 run) -->
                <div x-show="runs.length > 1" class="pt-4 border-t border-slate-800">
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Previous Runs</h3>
                    <div class="flex flex-wrap gap-2">
                        <template x-for="r in runs" :key="r.run_id">
                            <button type="button" @click="activeRunId = r.run_id"
                                    :class="activeRunId === r.run_id ? 'bg-blue-600/30 border-blue-500/50 text-white' : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-white'"
                                    class="px-3 py-1.5 rounded-lg border text-xs font-mono flex items-center gap-1.5 transition">
                                <span x-text="r.repo_name"></span>
                                <span class="text-[10px] opacity-70" x-text="'(' + r.status + ')'"></span>
                            </button>
                        </template>
                    </div>
                </div>

            </div>
        </div>

    </main>

    <!-- GitHub Token Modal -->
    <div x-show="showTokenModal" x-cloak
         class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
        <div @click.away="showTokenModal = false"
             class="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 shadow-2xl space-y-4">
            <div class="flex items-center justify-between border-b border-slate-800 pb-3">
                <div class="flex items-center gap-2">
                    <span class="text-xl">🐙</span>
                    <h3 class="font-bold text-white text-base">Connect GitHub Account</h3>
                </div>
                <button @click="showTokenModal = false" class="text-slate-400 hover:text-white text-lg">&times;</button>
            </div>

            <div class="space-y-3 text-xs text-slate-300">
                <p>Provide a GitHub Personal Access Token (PAT) with <code class="text-emerald-400 bg-slate-950 px-1 py-0.5 rounded">repo</code> scope to allow:</p>
                <ul class="list-disc list-inside space-y-1 text-slate-400 text-[11px]">
                    <li>Listing your public & private repositories in the selector</li>
                    <li>Fetching branches and triggering automated security scans</li>
                    <li>Submitting Pull Requests with verified AST patches</li>
                </ul>

                <div>
                    <label class="block font-medium text-slate-200 mb-1">Personal Access Token (classic or fine-grained)</label>
                    <input type="password" x-model="tokenInput"
                           placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
                           class="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2.5 text-xs text-white focus:outline-none focus:border-blue-500 transition font-mono">
                </div>

                <div x-show="tokenError" class="p-2 bg-red-950/40 border border-red-500/30 rounded-lg text-red-300 text-[11px]" x-text="tokenError"></div>
            </div>

            <div class="flex items-center justify-end gap-2 pt-3 border-t border-slate-800">
                <button type="button" @click="showTokenModal = false"
                        class="px-3.5 py-2 text-xs font-medium text-slate-400 hover:text-white transition">
                    Cancel
                </button>
                <button type="button" @click="saveGithubToken()"
                        :disabled="isSavingToken || !tokenInput"
                        class="bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-medium text-xs px-4 py-2 rounded-xl transition flex items-center gap-1.5">
                    <span x-show="!isSavingToken">Save & Connect</span>
                    <span x-show="isSavingToken" class="animate-spin">⏳</span>
                    <span x-show="isSavingToken">Validating...</span>
                </button>
            </div>
        </div>
    </div>

    <!-- Alpine.js Application Logic -->
    <script>
        function dashboardApp() {
            return {
                sourceTab: 'github',
                githubStatus: { connected: false },
                githubRepos: [],
                repoFilter: '',
                selectedRepoUrl: '',
                showTokenModal: false,
                tokenInput: '',
                tokenError: '',
                isSavingToken: false,

                agyStatus: { connected: false, provider: 'agy', model: 'gemini-3.8-flash', account: null },
                isConnectingAgy: false,
                authUrl: '',

                scanForm: {
                    repoUrl: './sample-vulnerable-nextjs',
                    targetBranch: 'main'
                },
                isDispatching: false,
                scanNotification: '',

                runs: [],
                activeRunId: null,
                expandedSteps: {},

                get activeRun() {
                    if (!this.runs || this.runs.length === 0) return null;
                    if (this.activeRunId) {
                        const found = this.runs.find(r => r.run_id === this.activeRunId);
                        if (found) return found;
                    }
                    return this.runs[this.runs.length - 1];
                },

                get filteredRepos() {
                    if (!this.repoFilter) return this.githubRepos;
                    const q = this.repoFilter.toLowerCase();
                    return this.githubRepos.filter(r =>
                        (r.full_name && r.full_name.toLowerCase().includes(q)) ||
                        (r.description && r.description.toLowerCase().includes(q))
                    );
                },

                initDashboard() {
                    this.fetchGithubStatus();
                    this.fetchAgyStatus();
                    this.fetchRuns();

                    // Periodic polling
                    setInterval(() => {
                        this.fetchRuns();
                        this.fetchAgyStatus();
                        if (this.githubStatus.connected && this.githubRepos.length === 0) {
                            this.fetchGithubRepos();
                        }
                    }, 3500);
                },

                async fetchGithubStatus() {
                    try {
                        const res = await fetch('/api/github/status');
                        if (res.ok) {
                            this.githubStatus = await res.json();
                            if (this.githubStatus.connected) {
                                this.fetchGithubRepos();
                            } else {
                                this.sourceTab = 'custom';
                            }
                        }
                    } catch (e) {
                        console.error('Error fetching GitHub status:', e);
                    }
                },

                async fetchGithubRepos() {
                    try {
                        const res = await fetch('/api/github/repos');
                        if (res.ok) {
                            this.githubRepos = await res.json();
                        }
                    } catch (e) {
                        console.error('Error fetching repos:', e);
                    }
                },

                async saveGithubToken() {
                    this.isSavingToken = true;
                    this.tokenError = '';
                    try {
                        const res = await fetch('/api/github/connect', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ token: this.tokenInput })
                        });
                        const data = await res.json();
                        if (res.ok) {
                            this.showTokenModal = false;
                            this.tokenInput = '';
                            await this.fetchGithubStatus();
                            this.sourceTab = 'github';
                        } else {
                            this.tokenError = data.detail || 'Failed to authenticate token with GitHub.';
                        }
                    } catch (e) {
                        this.tokenError = 'Connection error communicating with agent.';
                    } finally {
                        this.isSavingToken = false;
                    }
                },

                async disconnectGithub() {
                    if (!confirm('Disconnect GitHub account?')) return;
                    try {
                        await fetch('/api/github/disconnect', { method: 'POST' });
                        this.githubStatus = { connected: false };
                        this.githubRepos = [];
                        this.sourceTab = 'custom';
                    } catch (e) {
                        console.error('Failed to disconnect GitHub:', e);
                    }
                },

                onRepoSelect() {
                    if (!this.selectedRepoUrl) return;
                    this.scanForm.repoUrl = this.selectedRepoUrl;
                    const repo = this.githubRepos.find(r => r.clone_url === this.selectedRepoUrl);
                    if (repo && repo.default_branch) {
                        this.scanForm.targetBranch = repo.default_branch;
                    }
                },

                async fetchAgyStatus() {
                    try {
                        const res = await fetch('/api/agy/status');
                        if (res.ok) {
                            this.agyStatus = await res.json();
                        }
                    } catch (e) {
                        console.error('Error fetching AGY status:', e);
                    }
                },

                async connectAgy() {
                    this.isConnectingAgy = true;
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
                        this.isConnectingAgy = false;
                    }
                },

                loadPresetNextjs() {
                    this.sourceTab = 'custom';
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
                        this.activeRunId = data.run_id;
                        this.scanNotification = `Scan dispatched successfully! Run ID: ${data.run_id}`;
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
                            // If we don't have an activeRunId yet and runs exist, set it to latest
                            if (!this.activeRunId && this.runs.length > 0) {
                                this.activeRunId = this.runs[this.runs.length - 1].run_id;
                            }

                            // Auto-expand in_progress step if not toggled
                            const current = this.activeRun;
                            if (current && current.steps) {
                                for (const s of current.steps) {
                                    if (s.status === 'in_progress' && this.expandedSteps[s.id] === undefined) {
                                        this.expandedSteps[s.id] = true;
                                    }
                                }
                            }
                        }
                    } catch (e) {
                        console.error('Failed to fetch runs:', e);
                    }
                },

                toggleStep(stepId) {
                    this.expandedSteps[stepId] = !this.isStepExpanded(stepId);
                },

                isStepExpanded(stepId) {
                    if (this.expandedSteps[stepId] !== undefined) {
                        return this.expandedSteps[stepId];
                    }
                    // Auto-open in-progress or failed steps by default
                    const current = this.activeRun;
                    if (current && current.steps) {
                        const st = current.steps.find(s => s.id === stepId);
                        if (st && (st.status === 'in_progress' || st.status === 'failed')) {
                            return true;
                        }
                    }
                    return false;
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
    gemini_dir = Path.home() / ".gemini"
    is_connected = False
    account_email = None

    if gemini_dir.exists():
        for f in gemini_dir.glob("**/*"):
            if "token" in f.name.lower() or "auth" in f.name.lower() or "settings" in f.name.lower():
                is_connected = True
                break

    provider = getattr(settings, "llm_provider", "agy")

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
    return list(RUNS_STORE.values())
