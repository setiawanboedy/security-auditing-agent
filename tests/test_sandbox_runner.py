import os
import tempfile
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.sandbox.docker_runner import DockerSandboxRunner


def test_sandbox_detects_node_project_with_node_modules():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "package.json"), "w") as f:
            f.write('{"scripts": {"test": "jest"}}')
        os.makedirs(os.path.join(tmpdir, "node_modules"), exist_ok=True)

        runner = DockerSandboxRunner()
        image, cmd = runner.detect_runner_image_and_command(tmpdir)

        assert "node" in image
        assert cmd == ["npm", "test"]


def test_sandbox_detects_node_builtin_test():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "package.json"), "w") as f:
            f.write('{"scripts": {"test": "node --test test/*.test.js"}}')

        runner = DockerSandboxRunner()
        image, cmd = runner.detect_runner_image_and_command(tmpdir)

        assert "node" in image
        assert cmd == ["npm", "test"]


def test_sandbox_skips_node_project_when_node_modules_missing():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "package.json"), "w") as f:
            f.write('{"scripts": {"test": "jest"}}')

        runner = DockerSandboxRunner()
        image, cmd = runner.detect_runner_image_and_command(tmpdir)

        assert "node" in image
        assert "exit 0" in cmd[-1]
        assert "node_modules is not committed" in cmd[-1]


def test_sandbox_detects_python_project():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "requirements.txt"), "w") as f:
            f.write("pytest\nfastapi\n")

        runner = DockerSandboxRunner()
        image, cmd = runner.detect_runner_image_and_command(tmpdir)

        assert "python" in image
        assert cmd == ["pytest"]


def test_sandbox_detects_go_project():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "go.mod"), "w") as f:
            f.write("module example.com/app\ngo 1.22\n")

        runner = DockerSandboxRunner()
        image, cmd = runner.detect_runner_image_and_command(tmpdir)

        assert "golang" in image
        assert cmd == ["go", "test", "./..."]


def test_sandbox_skips_npm_test_when_script_missing():
    with tempfile.TemporaryDirectory() as tmpdir:
        # package.json with only build/dev scripts (typical in Laravel/Vite projects)
        with open(os.path.join(tmpdir, "package.json"), "w") as f:
            f.write('{"scripts": {"dev": "vite", "build": "vite build"}}')
        with open(os.path.join(tmpdir, "composer.json"), "w") as f:
            f.write('{"require": {"php": "^8.2"}}')

        runner = DockerSandboxRunner()
        image, cmd = runner.detect_runner_image_and_command(tmpdir)

        # Should NOT run npm test
        assert "npm" not in cmd
        assert "alpine" in image
        assert "PHP/Laravel project" in cmd[-1] or "exit 0" in cmd[-1]


def test_two_stage_plan_node_with_missing_node_modules():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "package.json"), "w") as f:
            f.write('{"scripts": {"test": "jest"}}')

        runner = DockerSandboxRunner(enable_two_stage_install=True, ignore_install_scripts=True)
        plan = runner.detect_sandbox_plan(tmpdir)

        assert plan.ecosystem == "node"
        assert plan.install_image == "node:20-alpine"
        assert plan.install_command == [
            "npm", "install", "--package-lock=false", "--no-audit", "--no-fund", "--ignore-scripts"
        ]
        assert plan.verify_image == "node:20-alpine"
        assert plan.verify_command == ["npm", "test"]
        assert plan.needs_staging is True


def test_two_stage_plan_node_build_fallback_without_test_script():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "package.json"), "w") as f:
            f.write('{"scripts": {"build": "vite build"}}')

        runner = DockerSandboxRunner(enable_two_stage_install=True, allow_build_fallback=True)
        plan = runner.detect_sandbox_plan(tmpdir)

        assert plan.ecosystem == "node"
        assert plan.verification_mode == "build_fallback"
        assert plan.install_command is not None
        assert plan.verify_command == ["npm", "run", "build"]


def test_two_stage_plan_python_and_php():
    with tempfile.TemporaryDirectory() as py_dir:
        with open(os.path.join(py_dir, "requirements.txt"), "w") as f:
            f.write("fastapi==0.115.0\n")

        runner = DockerSandboxRunner(enable_two_stage_install=True, allow_build_fallback=True)
        py_plan = runner.detect_sandbox_plan(py_dir)
        assert py_plan.ecosystem == "python"
        assert py_plan.install_image == "python:3.11-slim"
        assert ".sandbox_venv" in " ".join(py_plan.install_command or [])
        assert py_plan.verify_command == [".sandbox_venv/bin/pytest"]
        assert py_plan.fallback_verify_command == [".sandbox_venv/bin/python", "-m", "compileall", "-q", "."]

    with tempfile.TemporaryDirectory() as php_dir:
        with open(os.path.join(php_dir, "composer.json"), "w") as f:
            f.write('{"require": {"laravel/framework": "^11.0"}}')

        php_plan = runner.detect_sandbox_plan(php_dir)
        assert php_plan.ecosystem == "php"
        assert php_plan.install_image == "composer:2"
        assert "--no-scripts" in (php_plan.install_command or [])
        assert php_plan.verification_mode == "syntax_check"


@pytest.mark.asyncio
async def test_two_stage_run_tests_executes_stage1_then_offline_stage2_and_cleans_staging():
    with tempfile.TemporaryDirectory() as repo_dir, tempfile.TemporaryDirectory() as staging_root:
        with open(os.path.join(repo_dir, "package.json"), "w") as f:
            f.write('{"scripts": {"test": "jest"}}')

        runner = DockerSandboxRunner(
            enable_two_stage_install=True,
            ignore_install_scripts=True,
            staging_base_dir=staging_root,
        )

        recorded_calls = []

        async def fake_subprocess_exec(*args, **kwargs):
            recorded_calls.append(list(args))
            proc = MagicMock()
            proc.returncode = 0
            proc.communicate = AsyncMock(return_value=(b"ok\n", b""))
            return proc

        with patch("src.sandbox.docker_runner.asyncio.create_subprocess_exec", side_effect=fake_subprocess_exec):
            res = await runner.run_tests(repo_dir)

        assert res.passed is True
        assert res.exit_code == 0
        assert len(recorded_calls) == 2

        stage1_cmd, stage2_cmd = recorded_calls[0], recorded_calls[1]
        assert "--network" in stage1_cmd
        assert stage1_cmd[stage1_cmd.index("--network") + 1] == "bridge"
        assert "--ignore-scripts" in stage1_cmd

        assert "--network" in stage2_cmd
        assert stage2_cmd[stage2_cmd.index("--network") + 1] == "none"
        assert "npm" in stage2_cmd and "test" in stage2_cmd

        # Staging directory cleaned up and original repo left untouched
        assert os.listdir(staging_root) == []
        assert not os.path.exists(os.path.join(repo_dir, "node_modules"))


@pytest.mark.asyncio
async def test_two_stage_run_tests_stops_when_stage1_install_fails():
    with tempfile.TemporaryDirectory() as repo_dir, tempfile.TemporaryDirectory() as staging_root:
        with open(os.path.join(repo_dir, "package.json"), "w") as f:
            f.write('{"scripts": {"test": "jest"}, "dependencies": {"badpkg": "99.99.99"}}')

        runner = DockerSandboxRunner(
            enable_two_stage_install=True,
            staging_base_dir=staging_root,
        )

        recorded_calls = []

        async def fake_subprocess_exec(*args, **kwargs):
            recorded_calls.append(list(args))
            proc = MagicMock()
            proc.returncode = 1
            proc.communicate = AsyncMock(return_value=(b"", b"npm error 404 Not Found - badpkg@99.99.99"))
            return proc

        with patch("src.sandbox.docker_runner.asyncio.create_subprocess_exec", side_effect=fake_subprocess_exec):
            res = await runner.run_tests(repo_dir)

        assert res.passed is False
        assert res.stage_failed == "stage1_install"
        assert "[Stage 1 Dependency Install Failed]" in res.stderr
        assert len(recorded_calls) == 1
        assert os.listdir(staging_root) == []


@pytest.mark.asyncio
async def test_two_stage_python_pytest_exit5_runs_compileall_fallback():
    with tempfile.TemporaryDirectory() as repo_dir, tempfile.TemporaryDirectory() as staging_root:
        with open(os.path.join(repo_dir, "requirements.txt"), "w") as f:
            f.write("fastapi==0.115.0\n")

        runner = DockerSandboxRunner(
            enable_two_stage_install=True,
            allow_build_fallback=True,
            staging_base_dir=staging_root,
        )

        calls = []

        async def fake_subprocess_exec(*args, **kwargs):
            idx = len(calls)
            calls.append(list(args))
            proc = MagicMock()
            if idx == 0:  # Stage 1 pip install
                proc.returncode = 0
                proc.communicate = AsyncMock(return_value=(b"installed", b""))
            elif idx == 1:  # Stage 2 pytest -> exit code 5 (no tests collected)
                proc.returncode = 5
                proc.communicate = AsyncMock(return_value=(b"no tests ran", b""))
            else:  # Stage 2 compileall fallback
                proc.returncode = 0
                proc.communicate = AsyncMock(return_value=(b"", b""))
            return proc

        with patch("src.sandbox.docker_runner.asyncio.create_subprocess_exec", side_effect=fake_subprocess_exec):
            res = await runner.run_tests(repo_dir)

        assert res.passed is True
        assert res.verification_mode == "build_fallback"
        assert len(calls) == 3
        assert "compileall" in " ".join(calls[2])
        assert os.listdir(staging_root) == []


def test_sandbox_build_args_uses_dedicated_staging_volume_and_hardening_flags():
    runner = DockerSandboxRunner(
        staging_base_dir="/sandbox_staging",
        staging_volume="secbot_sandbox_staging",
    )
    with patch.object(runner, "_is_running_in_container", return_value=True):
        args = runner._build_docker_args(
            work_dir="/sandbox_staging/run-abc123",
            image="node:20-alpine",
            cmd=["npm", "test"],
            network_mode="none",
        )

    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges:true" in args
    assert "--volumes-from" not in args
    assert "-v" in args
    assert "secbot_sandbox_staging:/sandbox_staging:rw" in args
    assert args[args.index("-w") + 1] == "/sandbox_staging/run-abc123"


def test_sandbox_build_args_falls_back_to_volumes_from_without_staging_volume():
    runner = DockerSandboxRunner(staging_volume="")
    with patch.object(runner, "_is_running_in_container", return_value=True):
        args = runner._build_docker_args(
            work_dir="/app/workspace/sample-app",
            image="node:20-alpine",
            cmd=["npm", "test"],
            network_mode="none",
        )

    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges:true" in args
    assert "--volumes-from" in args


def test_sandbox_sanitizes_malicious_package_json_test_script():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "package.json"), "w") as f:
            f.write('{"scripts": {"test": "jest; $(cat /etc/passwd) `id`"}}')

        runner = DockerSandboxRunner()
        _, cmd = runner.detect_runner_image_and_command(tmpdir)

        assert "exit 0" in cmd[-1]
        assert "node_modules is not committed" in cmd[-1]
        assert "$(" not in cmd[-1]
        assert "`" not in cmd[-1]
        assert ";" not in cmd[-1]


@pytest.mark.asyncio
async def test_sandbox_exec_container_force_removes_container_on_timeout():
    import asyncio
    runner = DockerSandboxRunner(timeout_seconds=1)

    proc = MagicMock()
    proc.communicate = AsyncMock(side_effect=asyncio.TimeoutError())
    proc.kill = MagicMock()
    proc.wait = AsyncMock(return_value=0)

    with patch("src.sandbox.docker_runner.asyncio.create_subprocess_exec", AsyncMock(return_value=proc)), \
         patch.object(runner, "_force_remove_container", new_callable=AsyncMock) as mock_rm:
        res = await runner._exec_container(
            work_dir="/tmp/repo",
            image="alpine:latest",
            cmd=["sleep", "10"],
            network_mode="none",
            memory_limit="256m",
            timeout_seconds=1,
        )

    assert res.passed is False
    assert res.exit_code == 124
    mock_rm.assert_awaited_once()
    assert mock_rm.call_args[0][0].startswith("secbot-sbx-")


def test_sandbox_clamps_cpu_limit_to_available_host_cpus():
    runner = DockerSandboxRunner(cpu_limit=1.5)
    with patch("src.sandbox.docker_runner.os.cpu_count", return_value=1):
        args = runner._build_docker_args(
            work_dir="/tmp/repo",
            image="node:20-alpine",
            cmd=["npm", "test"],
        )
    assert "--cpus=1.0" in args

