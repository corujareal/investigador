import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.modules import provider  # noqa: E402


@pytest.mark.asyncio
async def test_run_provider_success():
    async def ok():
        return {"hello": "world"}

    result = await provider.run_provider("test", "DNS", ok, timeout=2)
    assert result.status == provider.STATUS_OK
    assert result.data == {"hello": "world"}
    assert result.ok is True


@pytest.mark.asyncio
async def test_run_provider_none_is_no_result():
    async def empty():
        return None

    result = await provider.run_provider("test", "DNS", empty, timeout=2)
    assert result.status == provider.STATUS_NO_RESULT
    assert result.ok is True  # NO_RESULT ainda conta como o provider ter rodado com sucesso


@pytest.mark.asyncio
async def test_run_provider_timeout_is_bounded():
    async def hangs_forever():
        await asyncio.sleep(999)

    result = await provider.run_provider("test", "RDAP", hangs_forever, timeout=0.2, retries=1, retry_delay=0.05)
    assert result.status == provider.STATUS_TIMEOUT
    assert result.ok is False
    assert result.duration_ms < 2000, "o timeout+retry deve limitar o tempo total, nunca travar indefinidamente"


@pytest.mark.asyncio
async def test_run_provider_exception_becomes_failed_not_crash():
    async def raises():
        raise ValueError("algo quebrou")

    result = await provider.run_provider("test", "SEARCH", raises, timeout=2, retries=0)
    assert result.status == provider.STATUS_FAILED
    assert "algo quebrou" in result.error
    assert result.ok is False


@pytest.mark.asyncio
async def test_run_provider_retries_before_giving_up():
    attempts = {"count": 0}

    async def fails_once_then_succeeds():
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise ConnectionError("primeira tentativa falha")
        return "sucesso na segunda tentativa"

    result = await provider.run_provider("test", "SEARCH", fails_once_then_succeeds, timeout=2, retries=1, retry_delay=0.01)
    assert result.status == provider.STATUS_OK
    assert attempts["count"] == 2


def test_unavailable_helper():
    result = provider.unavailable("bing", "SEARCH", "API key ausente")
    assert result.status == provider.STATUS_UNAVAILABLE
    assert result.ok is False
    assert result.error == "API key ausente"
