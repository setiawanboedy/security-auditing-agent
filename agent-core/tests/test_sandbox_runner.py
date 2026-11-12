import os
import tempfile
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


