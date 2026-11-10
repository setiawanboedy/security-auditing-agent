import pytest
from unittest.mock import AsyncMock, patch
from src.llm.agy_client import AgyClient
from src.llm.client import create_llm_client, LiteLLMClient
from src.config import settings


@pytest.mark.asyncio
async def test_agy_client_reachability_triage():
    client = AgyClient(cli_path="agy")

    # Mock the internal prompt executor
    with patch.object(client, "run_prompt", new_callable=AsyncMock) as mock_run:
        mock_run.return_value = '{"is_reachable": true, "confidence": 0.95, "reason": "Active import found"}'

        result = await client.check_reachability(
            package_name="nanoid",
            vuln_description="Predictable ID",
            code_snippets=["import { nanoid } from 'nanoid';"]
        )

        assert "raw" in result
        assert 'is_reachable": true' in result["raw"]
        mock_run.assert_called_once()
        prompt_arg = mock_run.call_args[0][0]
        assert "nanoid" in prompt_arg
        assert "Predictable ID" in prompt_arg


@pytest.mark.asyncio
async def test_agy_client_generate_code_patch():
    client = AgyClient(cli_path="agy")

    with patch.object(client, "run_prompt", new_callable=AsyncMock) as mock_run:
        mock_run.return_value = "```json\n{\"nanoid\": \"3.3.8\"}\n```"

        patch_res = await client.generate_code_patch(
            file_path="package.json",
            file_content='{"nanoid": "3.3.7"}',
            vuln_id="CVE-2024-21538",
            vuln_description="Predictable ID",
            fixed_version="3.3.8"
        )

        assert "3.3.8" in patch_res
        mock_run.assert_called_once()
        prompt_arg = mock_run.call_args[0][0]
        assert "package.json" in prompt_arg
        assert "CVE-2024-21538" in prompt_arg


@pytest.mark.asyncio
async def test_agy_client_cli_missing_raises_error():
    client = AgyClient(cli_path="non_existent_binary_xyz_123")
    client._sdk_available = False

    with pytest.raises(FileNotFoundError) as exc:
        await client._execute_via_cli("Hello world")

    assert "not found in PATH" in str(exc.value)


def test_create_llm_client_factory():
    # Test litellm default
    settings.llm_provider = "litellm"
    client_litellm = create_llm_client()
    assert isinstance(client_litellm, LiteLLMClient)

    # Test agy provider
    settings.llm_provider = "agy"
    client_agy = create_llm_client()
    assert isinstance(client_agy, AgyClient)

    # Reset
    settings.llm_provider = "litellm"

