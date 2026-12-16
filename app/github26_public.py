"""Anybody's public year for /github26: the daily counts on a GitHub profile, from a name and no sign-in.

GitHub answers only for who is asking, so this server asks with a key of its
own that can see public information and nothing else. It is told what a stranger
sees on the profile: a count for each day. The answers are kept in memory for an
hour, because friends look each other up and GitHub allows the key 5,000
questions an hour.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field

import httpx

from app import github26 as gh

logger = logging.getLogger(__name__)

YEAR = 2026
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,38}")      # GitHub's own rule, and the underscore some companies' accounts have
KEEP_SECONDS, KEEP_NOBODY_SECONDS, KEEP_MOST = 3600, 600, 8000
AT_ONCE, WAITING = 24, 48        # questions to GitHub at the same time (timed: 60 names in 5 s), and how many more may wait, a few seconds at most
MAX_STREAK_YEARS = 10
SPARE = 100                      # questions an hour left alone, so the key is never quite used up

CALENDAR = """
query($name: String!, $from: DateTime!, $to: DateTime!) {
  rateLimit {
    remaining
    resetAt
  }
  user(login: $name) {
    login
    contributionsCollection(
      from: $from
      to: $to
    ) {
      contributionCalendar {
        weeks {
          contributionDays {
            date
            contributionCount
            weekday
          }
        }
      }
    }
  }
}""".strip()


class Busy(RuntimeError):
    """GitHub cannot be asked now.

    Attributes:
        seconds: How long until it is worth trying again.
    """

    def __init__(self, seconds: int):
        super().__init__("GitHub cannot be asked now")
        self.seconds = seconds


@dataclass(frozen=True)
class Year:
    """What a stranger can see of somebody's 2026.

    Attributes:
        login: Their name as GitHub writes it.
        calendar: ``[date, count, weekday]`` for each day so far (weekday 0 = Sunday).
        before: Days of unbroken streak before the calendar's first day.
        today: The day it was asked, in GitHub's time (UTC).
    """

    login: str
    calendar: list[list] = field(default_factory=list)
    before: int = 0
    today: str = ""

    def numbers(self) -> dict[str, int]:
        """The numbers their last card can carry, by kind (github26_card.KINDS), counted as the film counts them."""
        counts = [n for _, n, _ in self.calendar]
        if len(counts) > 1 and counts[-1] == 0 and self.calendar[-1][0] >= self.today:
            counts.pop()                                       # today is not over, so it is not missed
        run = next((i for i, n in enumerate(reversed(counts)) if n == 0), len(counts))
        found = {"days": run + (self.before if run == len(counts) else 0), "contributions": sum(counts),
                 "contributions-in-a-day": max(counts, default=0), "active-days": sum(n > 0 for n in counts)}
        return {kind: n for kind, n in found.items() if n > 0}


_kept: OrderedDict[str, tuple[float, Year | None]] = OrderedDict()
_asking: dict[str, asyncio.Task] = {}
_gate: dict = {}
_closed_until = 0.0              # the key has no questions left until then


async def year_of(name: str, key: str) -> Year | None:
    """Look up somebody's year.

    Args:
        name: A GitHub name that NAME matches.
        key: GITHUB26_PUBLIC_TOKEN.

    Returns:
        Their year, or None when nobody has that name.

    Raises:
        Busy: GitHub cannot be asked now.
    """
    who = name.lower()
    until, year = _kept.get(who, (0.0, None))
    if until > time.monotonic():
        _kept.move_to_end(who)
        return year
    task = _asking.get(who)
    if task is None:
        if len(_asking) >= AT_ONCE + WAITING:
            raise Busy(20)
        if _closed_until > time.monotonic():
            raise Busy(int(_closed_until - time.monotonic()) + 1)
        task = _asking[who] = asyncio.create_task(_look_up(who, key))
        task.add_done_callback(lambda done: (_asking.pop(who, None), done.cancelled() or done.exception()))
    return await asyncio.shield(task)


async def _look_up(who: str, key: str) -> Year | None:
    loop = asyncio.get_running_loop()
    if _gate.get("loop") is not loop:
        _gate.update(loop=loop, open=asyncio.Semaphore(AT_ONCE))
    async with _gate["open"]:
        now = dt.datetime.now(dt.timezone.utc).date()
        today = min(now, dt.date(YEAR, 12, 31))
        year = await _ask(who, key, dt.date(YEAR, 1, 1), today)
        if year is not None:
            days = year.calendar if now > today or not year.calendar or year.calendar[-1][1] else year.calendar[:-1]
            before, first, unbroken = 0, dt.date(YEAR, 1, 1), bool(days) and all(n for _, n, _ in days)
            for _ in range(MAX_STREAK_YEARS if unbroken else 0):
                to = first - dt.timedelta(days=1)
                first = to - dt.timedelta(days=364)
                earlier = await _ask(who, key, first, to)
                run = next((i for i, (_, n, _) in enumerate(reversed(earlier.calendar if earlier else [])) if n == 0), len(earlier.calendar) if earlier else 0)
                before += run
                if not earlier or run < len(earlier.calendar):
                    break
            year = Year(year.login, year.calendar, before, now.isoformat())
    _kept[who] = (time.monotonic() + (KEEP_SECONDS if year else KEEP_NOBODY_SECONDS), year)
    while len(_kept) > KEEP_MOST:
        _kept.popitem(last=False)
    return year


async def _ask(who: str, key: str, first: dt.date, last: dt.date) -> Year | None:
    """Ask GitHub for one stretch of somebody's calendar. None when nobody has that name."""
    global _closed_until
    try:
        async with gh.connection() as client:
            r = await client.post(gh.GRAPHQL_URL, headers={"Authorization": f"Bearer {key}", "User-Agent": gh.USER_AGENT}, json={
                "query": CALENDAR, "variables": {"name": who, "from": f"{first}T00:00:00Z", "to": f"{last}T23:59:59Z"}})
        body = r.json() if r.status_code == 200 else {}
        kinds = {e.get("type") for e in body.get("errors") or []}
        if r.status_code in (403, 429) or "RATE_LIMITED" in kinds:
            _closed_until = time.monotonic() + min(3600, int(r.headers.get("retry-after") or 60))
            raise Busy(int(_closed_until - time.monotonic()) + 1)
        if r.status_code == 401:
            logger.error("github26: GitHub does not accept GITHUB26_PUBLIC_TOKEN any more")
        data = body.get("data")
        if data is None or kinds - {"NOT_FOUND"}:
            raise Busy(15)
        limit = data.get("rateLimit") or {}
        if limit.get("remaining", SPARE) < SPARE:
            left = dt.datetime.fromisoformat(limit["resetAt"].replace("Z", "+00:00")) - dt.datetime.now(dt.timezone.utc)
            _closed_until = time.monotonic() + max(5, left.total_seconds())
        if not data.get("user"):
            return None
        weeks = data["user"]["contributionsCollection"]["contributionCalendar"]["weeks"]
        days = [[d["date"], d["contributionCount"], d["weekday"]] for w in weeks for d in w["contributionDays"] if first.isoformat() <= d["date"] <= last.isoformat()]
        return Year(data["user"]["login"], days)
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as e:
        logger.warning("github26: a public year could not be read (%s)", type(e).__name__)
        raise Busy(15) from e
