from typing import Dict, List, Optional
from pydantic import BaseModel, Field
from enum import Enum


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class ScannerSource(str, Enum):
    TRIVY = "trivy"
    SEMGREP = "semgrep"


class VulnerabilityItem(BaseModel):
    vuln_id: str = Field(description="CVE ID (e.g., CVE-2024-21538) or Semgrep Rule ID")
    source: str = Field(description="'trivy' for SCA or 'semgrep' for SAST")
    severity: str = Field(description="Normalized severity: CRITICAL, HIGH, etc.")
    target_file: str = Field(description="Affected file path relative to repo root")
    description: str = Field(description="Vulnerability description or finding message")
    package_name: Optional[str] = Field(default=None, description="Affected package name (for SCA)")
    installed_version: Optional[str] = Field(default=None, description="Installed version of dependency")
    fixed_version: Optional[str] = Field(default=None, description="Version containing the fix")
    line_start: Optional[int] = Field(default=None, description="Starting line number (for SAST)")
    line_end: Optional[int] = Field(default=None, description="Ending line number (for SAST)")
    code_snippet: Optional[str] = Field(default=None, description="Code snippet demonstrating the flaw")
    is_reachable: bool = Field(default=False, description="Determined during Reachability Triage")


class PoCVerificationResult(BaseModel):
    status: str = Field(
        default="not_applicable",
        description="not_applicable | red_to_green_passed | red_failed_to_reproduce | green_failed | skipped | error",
    )
    target_vuln_id: Optional[str] = None
    target_file: Optional[str] = None
    language: Optional[str] = None
    poc_filename: Optional[str] = None
    poc_code: Optional[str] = None
    red_exit_code: Optional[int] = None
    red_reproduced: bool = False
    green_exit_code: Optional[int] = None
    green_passed: bool = False
    red_output: Optional[str] = None
    green_output: Optional[str] = None
    summary: Optional[str] = None


class SecurityAgentState(BaseModel):
    run_id: Optional[str] = Field(default=None, description="Active execution Run ID")
    repo_url: str
    repo_name: str
    target_branch: str = "main"
    work_dir: str
    detected_vulns: List[VulnerabilityItem] = Field(default_factory=list)
    active_vuln: Optional[VulnerabilityItem] = None
    remediated_vulns: List[VulnerabilityItem] = Field(default_factory=list)
    pre_patch_files: Dict[str, str] = Field(
        default_factory=dict,
        description="Original pre-patch file contents keyed by relative path for Red-to-Green PoC proof",
    )
    generated_diff: Optional[str] = None
    test_output: Optional[str] = None
    poc_verification: Optional[PoCVerificationResult] = None
    retry_count: int = 0
    max_retries: int = 3
    is_verified: bool = False
    sandbox_skipped: bool = Field(default=False, description="Whether sandbox verification was bypassed due to missing test runner in offline environment")
    human_approved: bool = False
    pr_url: Optional[str] = None
    error_message: Optional[str] = None

