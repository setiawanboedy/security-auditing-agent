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

