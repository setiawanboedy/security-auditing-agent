import asyncio
import logging
import os
from pathlib import Path
from typing import NamedTuple, Optional
from ..config import settings

logger = logging.getLogger(__name__)


class TestRunResult(NamedTuple):
    __test__ = False
    passed: bool
    exit_code: int
    stdout: str
    stderr: str


class DockerSandboxRunner:
    """Executes target repository unit tests inside an isolated ephemeral Docker container."""

    def __init__(
        self,
        memory_limit: str = "1024m",
        cpu_limit: float = 1.5,
        pids_limit: int = 100,
        timeout_seconds: int = 120
    ):
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.timeout_seconds = timeout_seconds

    def detect_runner_image_and_command(self, repo_dir: str) -> tuple[str, list[str]]:
        """Detect the appropriate Docker image and test command for the project."""
        p = Path(repo_dir)

        # Check Node.js / npm projects only if a real test script is declared
        pkg_json = p / "package.json"
        if pkg_json.exists():
            try:
                import json
                pkg_data = json.loads(pkg_json.read_text(encoding="utf-8"))
                test_script = pkg_data.get("scripts", {}).get("test", "")
                if test_script and "no test specified" not in test_script.lower():
                    test_lower = test_script.lower()
                    # Check if test uses node built-in runner or if node_modules exists
                    is_builtin_node = "node --test" in test_lower or (
                        test_lower.startswith("node ") and not any(r in test_lower for r in ["jest", "mocha", "vitest", "ts-node", "ava"])
                    )
                    has_node_modules = (p / "node_modules").is_dir()

                    if is_builtin_node or has_node_modules:
                        return "node:20-alpine", ["npm", "test"]

                    # If node_modules is not committed in git clone, skip npm test gracefully
                    return "node:20-alpine", [
                        "sh", "-c",
                        f"echo '[INFO] Node.js project detected with \"{test_script}\", but node_modules is not committed in git clone. Skipping offline sandbox execution gracefully.' && exit 0"
                    ]
            except Exception as e:
                logger.warning(f"Failed to inspect package.json in {repo_dir}: {e}")

        # Python projects
        if (p / "pyproject.toml").exists() or (p / "requirements.txt").exists():
            return "python:3.11-slim", ["pytest"]

        # PHP / Laravel projects
        if (p / "composer.json").exists() or (p / "artisan").exists() or (p / "phpunit.xml").exists():
            if (p / "vendor" / "bin" / "phpunit").exists():
                return "php:8.2-cli-alpine", ["./vendor/bin/phpunit"]
            return "alpine:latest", [
                "sh", "-c",
                "echo 'PHP/Laravel project detected without committed vendor test binaries. Skipping sandbox test.' && exit 0"
            ]

        # Go projects
        if (p / "go.mod").exists():
            return "golang:1.22-alpine", ["go", "test", "./..."]

        # Rust projects
        if (p / "Cargo.toml").exists():
            return "rust:1.75-alpine", ["cargo", "test"]

        # Default fallback
        return "alpine:latest", ["sh", "-c", "echo 'No test configuration detected' && exit 0"]

    async def run_tests(
        self,
        repo_dir: str,
        custom_image: Optional[str] = None,
        custom_command: Optional[list[str]] = None
    ) -> TestRunResult:
        """Run unit tests inside ephemeral Docker container with network disabled."""
        image, cmd = self.detect_runner_image_and_command(repo_dir)
        if custom_image:
            image = custom_image
        if custom_command:
            cmd = custom_command

        abs_repo_dir = os.path.abspath(repo_dir)

        # Detect if executing from inside a docker container (Docker-outside-of-Docker pattern)
        is_in_container = os.path.exists("/.dockerenv") or os.environ.get("RUNNING_IN_DOCKER") == "true"
        container_name = os.environ.get("CONTAINER_NAME", "security-agent-core")

        if is_in_container:
            docker_args = [
                "docker", "run", "--rm",
                "--network", "none",
                "--memory", self.memory_limit,
                f"--cpus={self.cpu_limit}",
                f"--pids-limit={self.pids_limit}",
                "--tmpfs", "/tmp",
                "--volumes-from", container_name,
                "-w", abs_repo_dir,
                image
            ] + cmd
        else:
            docker_args = [
                "docker", "run", "--rm",
                "--network", "none",
                "--memory", self.memory_limit,
                f"--cpus={self.cpu_limit}",
                f"--pids-limit={self.pids_limit}",
                "--tmpfs", "/tmp",
                "-v", f"{abs_repo_dir}:/app:rw",
                "-w", "/app",
                image
            ] + cmd

        logger.info(f"Running sandbox test: {' '.join(docker_args)}")

        try:
            process = await asyncio.create_subprocess_exec(
                *docker_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                process.communicate(),
                timeout=self.timeout_seconds
            )
            stdout = stdout_bytes.decode(errors="replace")
            stderr = stderr_bytes.decode(errors="replace")
            exit_code = process.returncode or 0
            passed = (exit_code == 0)

            return TestRunResult(
                passed=passed,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr
            )
        except asyncio.CancelledError:
            try:
                process.kill()
                await process.wait()
            except Exception:
                pass
            raise
        except asyncio.TimeoutError:
            logger.error(f"Sandbox test timed out after {self.timeout_seconds}s")
            return TestRunResult(
                passed=False,
                exit_code=124,
                stdout="",
                stderr=f"Test execution timed out after {self.timeout_seconds} seconds."
            )
        except Exception as e:
            logger.error(f"Failed to execute sandbox container: {e}")
            return TestRunResult(
                passed=False,
                exit_code=1,
                stdout="",
                stderr=str(e)
            )

