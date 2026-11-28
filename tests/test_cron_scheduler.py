from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch
import pytest
from starlette.testclient import TestClient

from src.api.main import app
from src.scheduler.cron import (
    CronScheduler,
    cron_matches,
    get_next_run_iso,
    validate_cron_expression,
    validate_timezone,
)

client = TestClient(app)


def test_cron_expression_validation():
    assert validate_cron_expression("0  2 * * *") == "0 2 * * *"
    assert validate_cron_expression("*/15 0-6 * 1,6 0,7") == "*/15 0-6 * 1,6 0,7"

    for invalid in ["", "* * *", "60 2 * * *", "0 25 * * *", "0 2 * 13 *", "0 2 * * 8", "0 */0 * * *"]:
        with pytest.raises(ValueError):
            validate_cron_expression(invalid)


def test_timezone_validation():
    assert str(validate_timezone("Asia/Makassar")) == "Asia/Makassar"
    with pytest.raises(ValueError):
        validate_timezone("Invalid/Timezone_XYZ")


def test_cron_matches_standard_and_sunday():
    # 2026-11-29 is Sunday (weekday() == 6 -> cron dow 0/7)
    dt_sun = datetime(2026, 11, 29, 2, 0, tzinfo=timezone.utc)
    assert cron_matches("0 2 * * *", dt_sun) is True
    assert cron_matches("0 2 * * 0", dt_sun) is True
    assert cron_matches("0 2 * * 7", dt_sun) is True
    assert cron_matches("0 2 * * 1", dt_sun) is False
    assert cron_matches("1 2 * * *", dt_sun) is False
    assert cron_matches("0 */2 * * *", dt_sun) is True


def test_get_next_run_iso():
    now = datetime(2026, 11, 28, 1, 30, tzinfo=timezone.utc)
    nxt = get_next_run_iso("0 2 * * *", "UTC", now=now)
    assert nxt == "2026-11-28T02:00:00+00:00"

    after = datetime(2026, 11, 28, 2, 0, tzinfo=timezone.utc)
    nxt2 = get_next_run_iso("0 2 * * *", "UTC", now=after)
    assert nxt2 == "2026-11-29T02:00:00+00:00"


@pytest.mark.asyncio
async def test_cron_scheduler_fires_once_per_matching_minute():
    scheduler = CronScheduler()
    scheduler.configure(True, "0 2 * * *", "UTC")
    fired = 0

    async def on_tick():
        nonlocal fired
        fired += 1

    scheduler._dispatch_callback = on_tick
    match_dt = datetime(2026, 11, 28, 2, 0, 5, tzinfo=timezone.utc)
    same_min_later = datetime(2026, 11, 28, 2, 0, 40, tzinfo=timezone.utc)
    non_match = datetime(2026, 11, 28, 2, 1, 0, tzinfo=timezone.utc)

    assert await scheduler.check_and_fire(match_dt) is True
    assert await scheduler.check_and_fire(same_min_later) is False
    assert await scheduler.check_and_fire(non_match) is False
    assert fired == 1


@pytest.mark.asyncio
async def test_cron_scheduler_paused_does_not_fire():
    scheduler = CronScheduler()
    scheduler.configure(False, "0 2 * * *", "UTC")
    fired = 0

    async def on_tick():
        nonlocal fired
        fired += 1

    scheduler._dispatch_callback = on_tick
    assert await scheduler.check_and_fire(datetime(2026, 11, 28, 2, 0, tzinfo=timezone.utc)) is False
    assert fired == 0


def test_api_schedule_config_get_and_post():
    stored = {
        "enabled": True,
        "cron_expr": "0 2 * * *",
        "timezone": "Asia/Makassar",
        "last_run_at": None,
        "last_run_status": None,
        "updated_at": None,
    }

    with patch("src.api.auth.settings.dashboard_auth_token", None), \
         patch("src.api.main.get_scheduler_config", AsyncMock(return_value=stored)):
        resp = client.get("/api/schedule/config")
        assert resp.status_code == 200
        data = resp.json()
        assert data["enabled"] is True
        assert data["cron_expr"] == "0 2 * * *"
        assert data["timezone"] == "Asia/Makassar"
        assert data["next_run_at"] is not None

    updated = {**stored, "cron_expr": "0 */6 * * *", "timezone": "Asia/Jakarta"}
    with patch("src.api.auth.settings.dashboard_auth_token", None), \
         patch("src.api.main.save_scheduler_config", AsyncMock(return_value=updated)):
        resp = client.post(
            "/api/schedule/config",
            json={"enabled": True, "cron_expr": "0 */6 * * *", "timezone": "Asia/Jakarta"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        assert data["cron_expr"] == "0 */6 * * *"
        assert data["timezone"] == "Asia/Jakarta"

    with patch("src.api.auth.settings.dashboard_auth_token", None):
        bad_resp = client.post(
            "/api/schedule/config",
            json={"enabled": True, "cron_expr": "bad cron", "timezone": "UTC"},
        )
    assert bad_resp.status_code == 400
