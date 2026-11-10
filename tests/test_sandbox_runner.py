import os
import tempfile
import pytest
from src.sandbox.docker_runner import DockerSandboxRunner


def test_sandbox_detects_node_project():
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "package.json"), "w") as f:
            f.write('{"scripts": {"test": "jest"}}')

        runner = DockerSandboxRunner()
        image, cmd = runner.detect_runner_image_and_command(tmpdir)

        assert "node" in image
        assert cmd == ["npm", "test"]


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

