import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable, Optional, Set, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

logger = logging.getLogger(__name__)


def validate_timezone(tz_name: str) -> ZoneInfo:
    """Validate and return a ZoneInfo instance for an IANA timezone name."""
    cleaned = (tz_name or "").strip() or "UTC"
    try:
        return ZoneInfo(cleaned)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unknown timezone '{cleaned}'. Use an IANA timezone like 'Asia/Makassar' or 'UTC'.") from exc


def _parse_cron_field(field: str, min_val: int, max_val: int, is_dow: bool = False) -> Set[int]:
    """Parse a single standard 5-field cron token into its matching integer set."""
    if not field:
        raise ValueError("Empty cron field.")

    values: Set[int] = set()
    for part in field.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Invalid empty list item in cron field '{field}'.")

        step = 1
        if "/" in part:
            pieces = part.split("/")
            if len(pieces) != 2 or not pieces[1].isdigit():
                raise ValueError(f"Invalid step syntax '{part}' in cron field '{field}'.")
            part, step_str = pieces
            step = int(step_str)
            if step <= 0:
                raise ValueError(f"Step must be >= 1 in cron field '{field}'.")

        if part == "*":
            start, end = min_val, max_val
        elif "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise ValueError(f"Invalid range '{part}' in cron field '{field}'.")
            start, end = int(bounds[0]), int(bounds[1])
            if start > end:
                raise ValueError(f"Range start > end in '{part}'.")
        elif part.isdigit():
            val = int(part)
            start = val
            end = max_val if step > 1 and "/" in field else val
        else:
            raise ValueError(f"Invalid token '{part}' in cron field '{field}'.")

        if start < min_val or end > max_val:
            raise ValueError(f"Value out of bounds [{min_val}-{max_val}] in '{part}'.")

        for num in range(start, end + 1, step):
            values.add(0 if (is_dow and num == 7) else num)

    if not values:
        raise ValueError(f"Cron field '{field}' matched no values.")
    return values


def parse_cron_expression(expr: str) -> Tuple[Set[int], Set[int], Set[int], Set[int], Set[int]]:
    """Parse a 5-field cron expression (min hour dom month dow)."""
    parts = (expr or "").strip().split()
    if len(parts) != 5:
        raise ValueError("Cron expression must have exactly 5 fields: 'minute hour day month weekday'.")

    minutes = _parse_cron_field(parts[0], 0, 59)
    hours = _parse_cron_field(parts[1], 0, 23)
    days = _parse_cron_field(parts[2], 1, 31)
    months = _parse_cron_field(parts[3], 1, 12)
    weekdays = _parse_cron_field(parts[4], 0, 7, is_dow=True)
    return minutes, hours, days, months, weekdays


def validate_cron_expression(expr: str) -> str:
    """Validate and normalize a 5-field cron expression."""
    cleaned = " ".join((expr or "").strip().split())
    parse_cron_expression(cleaned)
    return cleaned


def _python_dow_to_cron(dt: datetime) -> int:
    # Python weekday(): Monday=0 .. Sunday=6 -> Cron: Sunday=0, Monday=1 .. Saturday=6
    return (dt.weekday() + 1) % 7


def _dom_and_dow_match(
    day: int,
    dow: int,
    dom_set: Set[int],
    dow_set: Set[int],
    dom_wildcard: bool,
    dow_wildcard: bool,
) -> bool:
    if dom_wildcard and dow_wildcard:
        return True
    if dom_wildcard:
        return dow in dow_set
    if dow_wildcard:
        return day in dom_set
    # Standard cron semantics: when both DOM and DOW are restricted, either match triggers
    return (day in dom_set) or (dow in dow_set)


def cron_matches(expr: str, dt: datetime) -> bool:
    """Return True if the given timezone-aware or naive datetime matches the cron expression."""
    parts = (expr or "").strip().split()
    minutes, hours, days, months, weekdays = parse_cron_expression(expr)
    dom_wildcard = parts[2] == "*"
    dow_wildcard = parts[4] == "*"

    if dt.minute not in minutes or dt.hour not in hours or dt.month not in months:
        return False
    return _dom_and_dow_match(
        dt.day,
        _python_dow_to_cron(dt),
        days,
        weekdays,
        dom_wildcard,
        dow_wildcard,
    )


def get_next_run_iso(expr: str, tz_name: str = "UTC", now: Optional[datetime] = None) -> Optional[str]:
    """Compute the next matching run timestamp (ISO-8601) after `now` within the next 366 days."""
    parts = (expr or "").strip().split()
    minutes, hours, days, months, weekdays = parse_cron_expression(expr)
    dom_wildcard = parts[2] == "*"
    dow_wildcard = parts[4] == "*"
    tz = validate_timezone(tz_name)

    base = (now or datetime.now(timezone.utc)).astimezone(tz)
    candidate = base.replace(second=0, microsecond=0) + timedelta(minutes=1)
    limit = candidate + timedelta(days=366)

    sorted_hours = sorted(hours)
    sorted_minutes = sorted(minutes)

    while candidate < limit:
        if candidate.month not in months:
            # Jump to first day of next month at 00:00
            if candidate.month == 12:
                candidate = candidate.replace(year=candidate.year + 1, month=1, day=1, hour=0, minute=0)
            else:
                candidate = candidate.replace(month=candidate.month + 1, day=1, hour=0, minute=0)
            continue

        if not _dom_and_dow_match(
            candidate.day,
            _python_dow_to_cron(candidate),
            days,
            weekdays,
            dom_wildcard,
            dow_wildcard,
        ):
            candidate = (candidate + timedelta(days=1)).replace(hour=0, minute=0)
            continue

        if candidate.hour not in hours:
            next_hours = [h for h in sorted_hours if h > candidate.hour]
            if next_hours:
                candidate = candidate.replace(hour=next_hours[0], minute=sorted_minutes[0])
            else:
                candidate = (candidate + timedelta(days=1)).replace(hour=0, minute=0)
            continue

        if candidate.minute not in minutes:
            next_mins = [m for m in sorted_minutes if m > candidate.minute]
            if next_mins:
                candidate = candidate.replace(minute=next_mins[0])
            else:
                candidate = (candidate + timedelta(hours=1)).replace(minute=0)
            continue

        return candidate.isoformat()

    return None


class CronScheduler:
    """Lightweight asyncio cron scheduler that triggers scheduled scans without external n8n."""

    def __init__(self, poll_interval_seconds: float = 20.0):
        self.poll_interval_seconds = poll_interval_seconds
        self.enabled: bool = True
        self.cron_expr: str = "0 2 * * *"
        self.timezone: str = "Asia/Makassar"
        self._dispatch_callback: Optional[Callable[[], Awaitable[None]]] = None
        self._task: Optional[asyncio.Task] = None
        self._running: bool = False
        self._last_fired_minute: Optional[str] = None

    def configure(self, enabled: bool, cron_expr: str, tz_name: str) -> None:
        normalized_expr = validate_cron_expression(cron_expr)
        validate_timezone(tz_name)
        self.enabled = bool(enabled)
        self.cron_expr = normalized_expr
        self.timezone = tz_name.strip() or "UTC"
        logger.info(
            f"[CronScheduler] Configured: enabled={self.enabled}, cron='{self.cron_expr}', tz='{self.timezone}'"
        )

    async def start(self, dispatch_callback: Callable[[], Awaitable[None]]) -> None:
        if self._running:
            return
        self._dispatch_callback = dispatch_callback
        self._running = True
        self._task = asyncio.create_task(self._run_loop())
        logger.info("[CronScheduler] Built-in cron scheduler started.")

    async def stop(self) -> None:
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        logger.info("[CronScheduler] Built-in cron scheduler stopped.")

    async def check_and_fire(self, now: Optional[datetime] = None) -> bool:
        """Evaluate current minute against configured cron and dispatch once per matching minute."""
        if not self.enabled or not self._dispatch_callback:
            return False

        tz = validate_timezone(self.timezone)
        local_now = (now or datetime.now(timezone.utc)).astimezone(tz)
        minute_key = local_now.strftime("%Y-%m-%d %H:%M")

        if self._last_fired_minute == minute_key:
            return False

        if not cron_matches(self.cron_expr, local_now):
            return False

        self._last_fired_minute = minute_key
        logger.info(
            f"[CronScheduler] Triggering scheduled batch scan at {minute_key} ({self.timezone}) "
            f"for cron '{self.cron_expr}'."
        )
        await self._dispatch_callback()
        return True

    async def _run_loop(self) -> None:
        while self._running:
            try:
                await self.check_and_fire()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning(f"[CronScheduler] Tick error: {exc}")
            await asyncio.sleep(self.poll_interval_seconds)
