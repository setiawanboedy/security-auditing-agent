-- PostgreSQL schema for Autonomous Security Auditing Bot

CREATE TABLE IF NOT EXISTS scan_runs (
    id SERIAL PRIMARY KEY,
    repo_url TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    target_branch VARCHAR(100) NOT NULL DEFAULT 'main',
    status VARCHAR(50) NOT NULL DEFAULT 'PENDING', -- PENDING, SCANNING, REMEDIATING, COMPLETED, FAILED
    error_message TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id SERIAL PRIMARY KEY,
    scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE CASCADE,
    vuln_id VARCHAR(100) NOT NULL,
    source VARCHAR(20) NOT NULL, -- trivy | semgrep
    severity VARCHAR(20) NOT NULL, -- CRITICAL | HIGH
    target_file TEXT NOT NULL,
    description TEXT,
    package_name VARCHAR(200),
    installed_version VARCHAR(100),
    fixed_version VARCHAR(100),
    line_start INTEGER,
    line_end INTEGER,
    code_snippet TEXT,
    is_reachable BOOLEAN DEFAULT FALSE,
    triage_reason TEXT,
    status VARCHAR(50) DEFAULT 'DETECTED', -- DETECTED, TRIAGED, PATCHED, REJECTED, VERIFIED
    pr_url TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_repo_vuln UNIQUE (scan_run_id, vuln_id, target_file)
);

CREATE TABLE IF NOT EXISTS patch_history (
    id SERIAL PRIMARY KEY,
    vulnerability_id INTEGER REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL,
    generated_diff TEXT NOT NULL,
    test_passed BOOLEAN DEFAULT FALSE,
    test_output TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Active Pipeline Runs & Real-time Execution History
CREATE TABLE IF NOT EXISTS pipeline_runs (
    run_id VARCHAR(64) PRIMARY KEY,
    repo_name VARCHAR(255) NOT NULL,
    repo_url TEXT NOT NULL,
    target_branch VARCHAR(128) NOT NULL DEFAULT 'main',
    status VARCHAR(64) NOT NULL,
    stage VARCHAR(128),
    steps JSONB DEFAULT '[]'::jsonb,
    state JSONB DEFAULT '{}'::jsonb,
    detected_vulns JSONB DEFAULT '[]'::jsonb,
    is_verified BOOLEAN DEFAULT FALSE,
    pr_url TEXT,
    error TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pipeline_runs_created_at ON pipeline_runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_pipeline_runs_status ON pipeline_runs(status);

-- Persistent Authentication Sessions (GitHub, Gemini API, AGY OAuth)
CREATE TABLE IF NOT EXISTS auth_sessions (
    provider VARCHAR(50) PRIMARY KEY, -- 'github', 'gemini', 'agy_oauth'
    token TEXT NOT NULL,
    auth_type VARCHAR(50) NOT NULL DEFAULT 'oauth', -- 'oauth', 'pat', 'api_key'
    account_info JSONB DEFAULT '{}'::jsonb,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Scheduled Repositories for Periodic Autonomous Auditing
CREATE TABLE IF NOT EXISTS scheduled_repositories (
    repo_name VARCHAR(255) PRIMARY KEY,
    repo_url TEXT NOT NULL,
    default_branch VARCHAR(128) NOT NULL DEFAULT 'main',
    is_active BOOLEAN DEFAULT TRUE,
    last_scanned_at TIMESTAMP WITH TIME ZONE,
    last_status VARCHAR(64),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scheduled_repos_active ON scheduled_repositories(is_active);

-- Lightweight LLM Observability & FinOps Traces
CREATE TABLE IF NOT EXISTS llm_traces (
    id SERIAL PRIMARY KEY,
    run_id VARCHAR(64),
    repo_name VARCHAR(255),
    node_name VARCHAR(64) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    model VARCHAR(128) NOT NULL,
    vuln_id VARCHAR(128),
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    usage_source VARCHAR(16) NOT NULL DEFAULT 'estimated', -- 'exact' | 'estimated'
    latency_ms INTEGER NOT NULL DEFAULT 0,
    estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    status VARCHAR(32) NOT NULL DEFAULT 'success', -- 'success' | 'error'
    error_message TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_llm_traces_run_id ON llm_traces(run_id);
CREATE INDEX IF NOT EXISTS idx_llm_traces_created_at ON llm_traces(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_llm_traces_node_name ON llm_traces(node_name);



