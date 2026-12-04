import asyncio
import json
import logging
import os
import re
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional

from ..config import settings

logger = logging.getLogger(__name__)


class TestRunResult(NamedTuple):
    __test__ = False
    passed: bool
    exit_code: int
    stdout: str
    stderr: str
    stage_failed: Optional[str] = None
    verification_mode: str = "test"


class PoCRunResult(NamedTuple):
    __test__ = False
    passed: bool
    status: str  # red_to_green_passed | red_failed_to_reproduce | green_failed | skipped | error
    red_exit_code: Optional[int]
    red_reproduced: bool
    green_exit_code: Optional[int]
    green_passed: bool
    red_output: str
    green_output: str
    poc_filename: str
    language: str
    docker_unavailable: bool = False


@dataclass
class SandboxExecutionPlan:
    ecosystem: str
    verify_image: str
    verify_command: List[str]
    install_image: Optional[str] = None
    install_command: Optional[List[str]] = None
    verification_mode: str = "test"
    fallback_verify_command: Optional[List[str]] = None
    needs_staging: bool = True


class DockerSandboxRunner:
    """Executes dependency provisioning and unit tests inside isolated ephemeral Docker containers."""

    def __init__(
        self,
        memory_limit: Optional[str] = None,
        cpu_limit: Optional[float] = None,
        pids_limit: int = 100,
        timeout_seconds: int = 120,
        enable_two_stage_install: Optional[bool] = None,
        install_timeout_seconds: Optional[int] = None,
        install_memory_limit: Optional[str] = None,
        ignore_install_scripts: Optional[bool] = None,
        allow_build_fallback: Optional[bool] = None,
        staging_base_dir: Optional[str] = None,
        staging_volume: Optional[str] = None,
    ):
        self.memory_limit = memory_limit or settings.sandbox_memory_limit
        self.cpu_limit = cpu_limit if cpu_limit is not None else settings.sandbox_cpu_limit
        self.pids_limit = pids_limit
        self.timeout_seconds = timeout_seconds
        self.enable_two_stage_install = (
            settings.sandbox_enable_two_stage_install
            if enable_two_stage_install is None
            else enable_two_stage_install
        )
        self.install_timeout_seconds = (
            settings.sandbox_install_timeout_seconds
            if install_timeout_seconds is None
            else install_timeout_seconds
        )
        self.install_memory_limit = install_memory_limit or settings.sandbox_install_memory_limit
        self.ignore_install_scripts = (
            settings.sandbox_ignore_install_scripts
            if ignore_install_scripts is None
            else ignore_install_scripts
        )
        self.allow_build_fallback = (
            settings.sandbox_allow_build_fallback
            if allow_build_fallback is None
            else allow_build_fallback
        )
        self.staging_base_dir = staging_base_dir or settings.sandbox_staging_dir
        self.staging_volume = staging_volume if staging_volume is not None else settings.sandbox_staging_volume

    def _node_install_command(self) -> List[str]:
        cmd = ["npm", "install", "--package-lock=false", "--no-audit", "--no-fund"]
        if self.ignore_install_scripts:
            cmd.append("--ignore-scripts")
        return cmd

    def _composer_install_command(self) -> List[str]:
        cmd = ["composer", "update", "--no-interaction", "--no-progress", "--prefer-dist"]
        if self.ignore_install_scripts:
            cmd.extend(["--no-scripts", "--no-plugins"])
        return cmd

    def detect_sandbox_plan(
        self,
        repo_dir: str,
        allow_two_stage: Optional[bool] = None,
    ) -> SandboxExecutionPlan:
        """Build a two-stage (Stage 1 install + Stage 2 offline verify) execution plan."""
        p = Path(repo_dir)
        two_stage = self.enable_two_stage_install if allow_two_stage is None else allow_two_stage

        # 1. Node.js / npm inspection
        pkg_json = p / "package.json"
        if pkg_json.exists():
            try:
                pkg_data = json.loads(pkg_json.read_text(encoding="utf-8"))
                scripts = pkg_data.get("scripts", {}) or {}
                test_script = str(scripts.get("test") or "").strip()
                has_real_test = bool(test_script) and ("no test specified" not in test_script.lower())
                has_node_modules = (p / "node_modules").is_dir()

                if has_real_test:
                    test_lower = test_script.lower()
                    is_builtin_node = "node --test" in test_lower or (
                        test_lower.startswith("node ")
                        and not any(r in test_lower for r in ["jest", "mocha", "vitest", "ts-node", "ava"])
                    )
                    if is_builtin_node or has_node_modules:
                        return SandboxExecutionPlan(
                            ecosystem="node",
                            verify_image="node:20-alpine",
                            verify_command=["npm", "test"],
                            verification_mode="test",
                        )
                    if two_stage:
                        return SandboxExecutionPlan(
                            ecosystem="node",
                            install_image="node:20-alpine",
                            install_command=self._node_install_command(),
                            verify_image="node:20-alpine",
                            verify_command=["npm", "test"],
                            verification_mode="test",
                        )
                    safe_test_script = re.sub(r"[^a-zA-Z0-9 _./:@+-]", "", test_script)[:80]
                    return SandboxExecutionPlan(
                        ecosystem="node",
                        verify_image="node:20-alpine",
                        verify_command=[
                            "sh",
                            "-c",
                            f"echo '[INFO] Node.js project detected with \"{safe_test_script}\", but node_modules is not committed in git clone. Skipping offline sandbox execution gracefully.' && exit 0",
                        ],
                        verification_mode="skipped",
                        needs_staging=False,
                    )

                # Pure Node project without real test script: consider typecheck/build fallback
                # unless composer.json is present (Laravel/Vite uses PHP as primary backend)
                if not (p / "composer.json").exists() and self.allow_build_fallback:
                    fallback_cmd: Optional[List[str]] = None
                    if scripts.get("typecheck"):
                        fallback_cmd = ["npm", "run", "typecheck"]
                    elif scripts.get("build"):
                        fallback_cmd = ["npm", "run", "build"]
                    elif (p / "tsconfig.json").exists():
                        fallback_cmd = ["npx", "--no-install", "tsc", "--noEmit"]

                    if fallback_cmd:
                        install_img = "node:20-alpine" if (two_stage and not has_node_modules) else None
                        install_cmd = self._node_install_command() if install_img else None
                        if has_node_modules or two_stage:
                            return SandboxExecutionPlan(
                                ecosystem="node",
                                install_image=install_img,
                                install_command=install_cmd,
                                verify_image="node:20-alpine",
                                verify_command=fallback_cmd,
                                verification_mode="build_fallback",
                            )
            except Exception as e:
                logger.warning(f"Failed to inspect package.json in {repo_dir}: {e}")

        # 2. Python projects
        if (p / "pyproject.toml").exists() or (p / "requirements.txt").exists():
            if two_stage:
                install_target = "-r requirements.txt pytest" if (p / "requirements.txt").exists() else ". pytest"
                return SandboxExecutionPlan(
                    ecosystem="python",
                    install_image="python:3.11-slim",
                    install_command=[
                        "sh",
                        "-c",
                        f"python -m venv .sandbox_venv && .sandbox_venv/bin/pip install --no-cache-dir --prefer-binary --quiet {install_target}",
                    ],
                    verify_image="python:3.11-slim",
                    verify_command=[".sandbox_venv/bin/pytest"],
                    fallback_verify_command=[".sandbox_venv/bin/python", "-m", "compileall", "-q", "."]
                    if self.allow_build_fallback
                    else None,
                    verification_mode="test",
                )
            return SandboxExecutionPlan(
                ecosystem="python",
                verify_image="python:3.11-slim",
                verify_command=["pytest"],
                verification_mode="test",
            )

        # 3. PHP / Laravel projects
        if (p / "composer.json").exists() or (p / "artisan").exists() or (p / "phpunit.xml").exists():
            if (p / "vendor" / "bin" / "phpunit").exists():
                return SandboxExecutionPlan(
                    ecosystem="php",
                    verify_image="php:8.2-cli-alpine",
                    verify_command=["./vendor/bin/phpunit"],
                    verification_mode="test",
                )
            has_phpunit_cfg = (p / "phpunit.xml").exists() or (p / "phpunit.xml.dist").exists()
            if two_stage and (p / "composer.json").exists():
                if has_phpunit_cfg:
                    return SandboxExecutionPlan(
                        ecosystem="php",
                        install_image="composer:2",
                        install_command=self._composer_install_command(),
                        verify_image="php:8.2-cli-alpine",
                        verify_command=[
                            "sh",
                            "-c",
                            "if [ -x ./vendor/bin/phpunit ]; then ./vendor/bin/phpunit; else echo 'phpunit binary not found after composer install'; exit 127; fi",
                        ],
                        verification_mode="test",
                    )
                if self.allow_build_fallback:
                    return SandboxExecutionPlan(
                        ecosystem="php",
                        install_image="composer:2",
                        install_command=self._composer_install_command(),
                        verify_image="php:8.2-cli-alpine",
                        verify_command=[
                            "sh",
                            "-c",
                            "find . -name '*.php' -not -path './vendor/*' -print0 | xargs -0 -r -n1 php -l",
                        ],
                        verification_mode="syntax_check",
                    )
            return SandboxExecutionPlan(
                ecosystem="php",
                verify_image="alpine:latest",
                verify_command=[
                    "sh",
                    "-c",
                    "echo 'PHP/Laravel project detected without committed vendor test binaries. Skipping sandbox test.' && exit 0",
                ],
                verification_mode="skipped",
                needs_staging=False,
            )

        # 4. Go projects
        if (p / "go.mod").exists():
            if two_stage:
                return SandboxExecutionPlan(
                    ecosystem="go",
                    install_image="golang:1.22-alpine",
                    install_command=["sh", "-c", "GOPATH=$(pwd)/.sandbox_gopath go mod download"],
                    verify_image="golang:1.22-alpine",
                    verify_command=["sh", "-c", "GOPATH=$(pwd)/.sandbox_gopath go test ./..."],
                    verification_mode="test",
                )
            return SandboxExecutionPlan(
                ecosystem="go",
                verify_image="golang:1.22-alpine",
                verify_command=["go", "test", "./..."],
                verification_mode="test",
            )

        # 5. Rust projects
        if (p / "Cargo.toml").exists():
            return SandboxExecutionPlan(
                ecosystem="rust",
                verify_image="rust:1.75-alpine",
                verify_command=["cargo", "test"],
                verification_mode="test",
            )

        # Default fallback
        return SandboxExecutionPlan(
            ecosystem="unknown",
            verify_image="alpine:latest",
            verify_command=["sh", "-c", "echo 'No test configuration detected' && exit 0"],
            verification_mode="skipped",
            needs_staging=False,
        )

    def detect_runner_image_and_command(self, repo_dir: str) -> tuple[str, list[str]]:
        """Legacy offline single-stage detector preserved for backwards compatibility."""
        plan = self.detect_sandbox_plan(repo_dir, allow_two_stage=False)
        return plan.verify_image, plan.verify_command

    @staticmethod
    def _is_running_in_container() -> bool:
        return os.path.exists("/.dockerenv") or os.environ.get("RUNNING_IN_DOCKER") == "true"

    def _resolve_staging_root(self, abs_repo_dir: str) -> Path:
        if self.staging_base_dir:
            return Path(self.staging_base_dir)

        ws_path = os.path.abspath(settings.workspace_path)
        if self._is_running_in_container() and os.path.exists(ws_path):
            return Path(ws_path) / ".sandbox_staging"

        try:
            if os.path.exists(ws_path) and os.path.commonpath([abs_repo_dir, ws_path]) == ws_path:
                return Path(ws_path) / ".sandbox_staging"
        except ValueError:
            pass

        return Path(tempfile.gettempdir()) / "secagent_sandbox_staging"

    def _prepare_staging_dir(self, abs_repo_dir: str) -> str:
        staging_root = self._resolve_staging_root(abs_repo_dir)
        staging_root.mkdir(parents=True, exist_ok=True)
        staging_dir = staging_root / f"run-{uuid.uuid4().hex[:12]}"
        shutil.copytree(
            abs_repo_dir,
            staging_dir,
            symlinks=True,
            ignore=shutil.ignore_patterns(
                ".git",
                "node_modules",
                "vendor",
                ".venv",
                ".sandbox_venv",
                ".sandbox_gopath",
                ".sandbox_staging",
                "__pycache__",
            ),
        )
        return str(staging_dir)

    @staticmethod
    def _cleanup_staging_dir(staging_dir: Optional[str]) -> None:
        if staging_dir and os.path.exists(staging_dir):
            shutil.rmtree(staging_dir, ignore_errors=True)

    def _uses_dedicated_staging_volume(self, work_dir: str) -> Optional[str]:
        """Return staging mount root if work_dir lives inside an isolated named staging volume."""
        if not self.staging_volume or not self.staging_base_dir:
            return None
        try:
            abs_base = os.path.abspath(self.staging_base_dir)
            abs_work = os.path.abspath(work_dir)
            if os.path.commonpath([abs_work, abs_base]) == abs_base:
                return self.staging_base_dir
        except ValueError:
            pass
        return None

    def _effective_cpu_limit(self) -> float:
        """Clamp sandbox CPU limit to available host CPUs so Docker never fails with exit code 125."""
        limit = max(0.05, float(self.cpu_limit or 0.8))
        host_cpus = os.cpu_count()
        if host_cpus and host_cpus >= 1:
            limit = min(limit, float(host_cpus))
        return round(limit, 2)

    def _build_docker_args(
        self,
        work_dir: str,
        image: str,
        cmd: List[str],
        network_mode: str = "none",
        memory_limit: Optional[str] = None,
        env_vars: Optional[Dict[str, str]] = None,
        container_name_override: Optional[str] = None,
        mount_workspace: bool = True,
    ) -> List[str]:
        container_name = os.environ.get("CONTAINER_NAME", "security-agent-core")
        mem = memory_limit or self.memory_limit

        args = [
            "docker",
            "run",
            "--rm",
        ]
        if container_name_override:
            args.extend(["--name", container_name_override])
        args.extend([
            "--network",
            network_mode,
            "--memory",
            mem,
            f"--cpus={self._effective_cpu_limit()}",
            f"--pids-limit={self.pids_limit}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs",
            "/tmp",
        ])

        if env_vars:
            for k, v in env_vars.items():
                args.extend(["-e", f"{k}={v}"])

        if mount_workspace:
            if self._is_running_in_container():
                staging_mount = self._uses_dedicated_staging_volume(work_dir)
                if staging_mount:
                    args.extend(["-v", f"{self.staging_volume}:{staging_mount}:rw", "-w", work_dir])
                else:
                    args.extend(["--volumes-from", container_name, "-w", work_dir])
            else:
                args.extend(["-v", f"{work_dir}:/app:rw", "-w", "/app"])

        args.append(image)
        args.extend(cmd)
        return args

    @staticmethod
    async def _force_remove_container(container_name: str) -> None:
        """Force-remove a sibling sandbox container on timeout or cancellation so it never lingers."""
        try:
            rm_proc = await asyncio.create_subprocess_exec(
                "docker", "rm", "-f", container_name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(rm_proc.wait(), timeout=10.0)
        except Exception:
            pass

    async def _exec_container(
        self,
        work_dir: str,
        image: str,
        cmd: List[str],
        network_mode: str,
        memory_limit: str,
        timeout_seconds: int,
        env_vars: Optional[Dict[str, str]] = None,
        verification_mode: str = "test",
        mount_workspace: bool = True,
    ) -> TestRunResult:
        sbx_container_name = f"secbot-sbx-{uuid.uuid4().hex[:12]}"
        docker_args = self._build_docker_args(
            work_dir=work_dir,
            image=image,
            cmd=cmd,
            network_mode=network_mode,
            memory_limit=memory_limit,
            env_vars=env_vars,
            container_name_override=sbx_container_name,
            mount_workspace=mount_workspace,
        )
        logger.info(f"Running sandbox container ({network_mode}): {' '.join(docker_args)}")

        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *docker_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout_seconds,
            )
            stdout = stdout_bytes.decode(errors="replace")
            stderr = stderr_bytes.decode(errors="replace")
            exit_code = process.returncode if process.returncode is not None else 0
            return TestRunResult(
                passed=(exit_code == 0),
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                verification_mode=verification_mode,
            )
        except asyncio.CancelledError:
            if process is not None:
                try:
                    process.kill()
                    await process.wait()
                except Exception:
                    pass
            await self._force_remove_container(sbx_container_name)
            raise
        except asyncio.TimeoutError:
            if process is not None:
                try:
                    process.kill()
                    await process.wait()
                except Exception:
                    pass
            await self._force_remove_container(sbx_container_name)
            logger.error(f"Sandbox execution timed out after {timeout_seconds}s")
            return TestRunResult(
                passed=False,
                exit_code=124,
                stdout="",
                stderr=f"Execution timed out after {timeout_seconds} seconds.",
                verification_mode=verification_mode,
            )
        except Exception as e:
            logger.error(f"Failed to execute sandbox container: {e}")
            return TestRunResult(
                passed=False,
                exit_code=1,
                stdout="",
                stderr=str(e),
                verification_mode=verification_mode,
            )

    async def run_tests(
        self,
        repo_dir: str,
        custom_image: Optional[str] = None,
        custom_command: Optional[list[str]] = None,
    ) -> TestRunResult:
        """Execute Stage 1 dependency provisioning (if needed) and Stage 2 offline verification."""
        abs_repo_dir = os.path.abspath(repo_dir)

        if custom_image or custom_command:
            image, cmd = self.detect_runner_image_and_command(repo_dir)
            staging_dir: Optional[str] = None
            try:
                target_dir = abs_repo_dir
                if self.staging_volume and self.staging_base_dir:
                    staging_dir = self._prepare_staging_dir(abs_repo_dir)
                    target_dir = staging_dir
                return await self._exec_container(
                    work_dir=target_dir,
                    image=custom_image or image,
                    cmd=custom_command or cmd,
                    network_mode="none",
                    memory_limit=self.memory_limit,
                    timeout_seconds=self.timeout_seconds,
                    env_vars={"CI": "true"},
                    verification_mode="custom",
                )
            finally:
                self._cleanup_staging_dir(staging_dir)

        plan = self.detect_sandbox_plan(abs_repo_dir)

        if not plan.needs_staging:
            return await self._exec_container(
                work_dir=abs_repo_dir,
                image=plan.verify_image,
                cmd=plan.verify_command,
                network_mode="none",
                memory_limit=self.memory_limit,
                timeout_seconds=self.timeout_seconds,
                verification_mode=plan.verification_mode,
                mount_workspace=(plan.verification_mode != "skipped"),
            )

        staging_dir: Optional[str] = None
        stage1_stdout = ""
        try:
            staging_dir = self._prepare_staging_dir(abs_repo_dir)

            # Stage 1: Dependency provisioning in isolated staging copy
            if plan.install_image and plan.install_command:
                stage1_res = await self._exec_container(
                    work_dir=staging_dir,
                    image=plan.install_image,
                    cmd=plan.install_command,
                    network_mode="bridge",
                    memory_limit=self.install_memory_limit,
                    timeout_seconds=self.install_timeout_seconds,
                    env_vars={"CI": "true"},
                    verification_mode=plan.verification_mode,
                )
                stage1_stdout = stage1_res.stdout.strip()
                if not stage1_res.passed:
                    stage1_err = stage1_res.stderr.strip() or stage1_stdout or "Stage 1 dependency install failed."
                    return TestRunResult(
                        passed=False,
                        exit_code=stage1_res.exit_code,
                        stdout=stage1_stdout,
                        stderr=f"[Stage 1 Dependency Install Failed]\n{stage1_err}",
                        stage_failed="stage1_install",
                        verification_mode=plan.verification_mode,
                    )

            # Stage 2: Offline verification (--network none)
            stage2_res = await self._exec_container(
                work_dir=staging_dir,
                image=plan.verify_image,
                cmd=plan.verify_command,
                network_mode="none",
                memory_limit=self.memory_limit,
                timeout_seconds=self.timeout_seconds,
                env_vars={"CI": "true"},
                verification_mode=plan.verification_mode,
            )

            # For pytest exit code 5 (no tests collected), run compileall syntax fallback if configured
            if (
                not stage2_res.passed
                and plan.ecosystem == "python"
                and stage2_res.exit_code == 5
                and plan.fallback_verify_command
            ):
                fallback_res = await self._exec_container(
                    work_dir=staging_dir,
                    image=plan.verify_image,
                    cmd=plan.fallback_verify_command,
                    network_mode="none",
                    memory_limit=self.memory_limit,
                    timeout_seconds=self.timeout_seconds,
                    env_vars={"CI": "true"},
                    verification_mode="build_fallback",
                )
                combined_stdout = "\n".join(
                    p for p in [stage1_stdout, "[Stage 2] Pytest collected 0 tests; ran compileall syntax check.", fallback_res.stdout.strip()] if p
                )
                return TestRunResult(
                    passed=fallback_res.passed,
                    exit_code=fallback_res.exit_code,
                    stdout=combined_stdout,
                    stderr=fallback_res.stderr,
                    stage_failed=None if fallback_res.passed else "stage2_verify",
                    verification_mode="build_fallback",
                )

            combined_stdout = "\n".join(
                p
                for p in [
                    ("[Stage 1] Dependencies provisioned in isolated staging directory." if plan.install_command else ""),
                    stage2_res.stdout.strip(),
                ]
                if p
            )
            return TestRunResult(
                passed=stage2_res.passed,
                exit_code=stage2_res.exit_code,
                stdout=combined_stdout,
                stderr=stage2_res.stderr,
                stage_failed=None if stage2_res.passed else "stage2_verify",
                verification_mode=plan.verification_mode,
            )
        finally:
            self._cleanup_staging_dir(staging_dir)

    @staticmethod
    def detect_poc_runtime(target_file: str) -> Optional[tuple[str, str, str, List[str]]]:
        """Map a SAST target file extension to (language, docker_image, poc_filename, command)."""
        suffix = Path(target_file).suffix.lower()
        if suffix == ".py":
            return ("python", "python:3.11-slim", "_secbot_poc_test.py", ["python3", "_secbot_poc_test.py"])
        if suffix in {".js", ".cjs"}:
            return ("node", "node:20-alpine", "_secbot_poc_test.js", ["node", "_secbot_poc_test.js"])
        if suffix in {".mjs", ".ts", ".jsx", ".tsx"}:
            return ("node", "node:20-alpine", "_secbot_poc_test.mjs", ["node", "_secbot_poc_test.mjs"])
        if suffix in {".php", ".phtml"}:
            return ("php", "php:8.2-cli-alpine", "_secbot_poc_test.php", ["php", "_secbot_poc_test.php"])
        return None

    @staticmethod
    def _is_docker_unavailable(output: str) -> bool:
        lower = (output or "").lower()
        return any(
            phrase in lower
            for phrase in (
                "cannot connect to the docker daemon",
                "is the docker daemon running",
                "docker: not found",
                "docker: command not found",
                "no such file or directory: 'docker'",
                "the system cannot find the file specified",
            )
        )

    async def run_adversarial_poc(
        self,
        repo_dir: str,
        target_rel_path: str,
        pre_patch_content: str,
        poc_code: str,
        timeout_seconds: int = 60,
    ) -> PoCRunResult:
        """Run a Red-to-Green adversarial PoC inside isolated --network none staging containers.

        1. RED phase: Run PoC against pre-patch vulnerable code -> MUST FAIL (exit_code != 0).
        2. GREEN phase: Run identical PoC against post-patch code -> MUST PASS (exit_code == 0).
        """
        runtime = self.detect_poc_runtime(target_rel_path)
        if not runtime:
            return PoCRunResult(
                passed=False,
                status="skipped",
                red_exit_code=None,
                red_reproduced=False,
                green_exit_code=None,
                green_passed=False,
                red_output="",
                green_output="",
                poc_filename="",
                language="unsupported",
                docker_unavailable=False,
            )

        language, image, poc_filename, cmd = runtime
        abs_repo_dir = os.path.abspath(repo_dir)
        patched_file_path = (Path(abs_repo_dir) / target_rel_path).resolve()
        try:
            patched_file_path.relative_to(Path(abs_repo_dir).resolve())
        except ValueError:
            return PoCRunResult(
                passed=False,
                status="error",
                red_exit_code=None,
                red_reproduced=False,
                green_exit_code=None,
                green_passed=False,
                red_output="Target path escapes repository root.",
                green_output="",
                poc_filename=poc_filename,
                language=language,
            )

        if not patched_file_path.exists():
            return PoCRunResult(
                passed=False,
                status="error",
                red_exit_code=None,
                red_reproduced=False,
                green_exit_code=None,
                green_passed=False,
                red_output=f"Patched file not found: {target_rel_path}",
                green_output="",
                poc_filename=poc_filename,
                language=language,
            )

        patched_content = patched_file_path.read_text(encoding="utf-8", errors="ignore")
        staging_dir: Optional[str] = None
        try:
            staging_dir = self._prepare_staging_dir(abs_repo_dir)
            staged_target = Path(staging_dir) / target_rel_path
            staged_target.parent.mkdir(parents=True, exist_ok=True)
            staged_poc = Path(staging_dir) / poc_filename
            staged_poc.write_text(poc_code, encoding="utf-8")

            # Phase 1 (RED): Write original vulnerable code and expect non-zero exit
            staged_target.write_text(pre_patch_content, encoding="utf-8")
            red_res = await self._exec_container(
                work_dir=staging_dir,
                image=image,
                cmd=cmd,
                network_mode="none",
                memory_limit=self.memory_limit,
                timeout_seconds=timeout_seconds,
                env_vars={"CI": "true", "SECBOT_POC_PHASE": "red"},
                verification_mode="adversarial_poc_red",
            )
            red_combined = "\n".join(p for p in [red_res.stdout.strip(), red_res.stderr.strip()] if p)

            if self._is_docker_unavailable(red_combined):
                return PoCRunResult(
                    passed=False,
                    status="skipped",
                    red_exit_code=red_res.exit_code,
                    red_reproduced=False,
                    green_exit_code=None,
                    green_passed=False,
                    red_output=red_combined,
                    green_output="",
                    poc_filename=poc_filename,
                    language=language,
                    docker_unavailable=True,
                )

            if red_res.exit_code == 0:
                return PoCRunResult(
                    passed=False,
                    status="red_failed_to_reproduce",
                    red_exit_code=0,
                    red_reproduced=False,
                    green_exit_code=None,
                    green_passed=False,
                    red_output=red_combined or "PoC exited 0 on pre-patch code (failed to reproduce vulnerability).",
                    green_output="",
                    poc_filename=poc_filename,
                    language=language,
                )

            # Phase 2 (GREEN): Restore patched code and expect exit 0
            staged_target.write_text(patched_content, encoding="utf-8")
            green_res = await self._exec_container(
                work_dir=staging_dir,
                image=image,
                cmd=cmd,
                network_mode="none",
                memory_limit=self.memory_limit,
                timeout_seconds=timeout_seconds,
                env_vars={"CI": "true", "SECBOT_POC_PHASE": "green"},
                verification_mode="adversarial_poc_green",
            )
            green_combined = "\n".join(p for p in [green_res.stdout.strip(), green_res.stderr.strip()] if p)

            if green_res.exit_code == 0:
                return PoCRunResult(
                    passed=True,
                    status="red_to_green_passed",
                    red_exit_code=red_res.exit_code,
                    red_reproduced=True,
                    green_exit_code=0,
                    green_passed=True,
                    red_output=red_combined,
                    green_output=green_combined,
                    poc_filename=poc_filename,
                    language=language,
                )

            return PoCRunResult(
                passed=False,
                status="green_failed",
                red_exit_code=red_res.exit_code,
                red_reproduced=True,
                green_exit_code=green_res.exit_code,
                green_passed=False,
                red_output=red_combined,
                green_output=green_combined or f"PoC still failed after patch (exit {green_res.exit_code}).",
                poc_filename=poc_filename,
                language=language,
            )
        finally:
            self._cleanup_staging_dir(staging_dir)
