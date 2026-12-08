"""Detection agent tools: the only ways the agent (and the API) can look at activity.

Each tool is a plain async function over a database session with a narrow, typed result,
so it can be unit-tested, exposed as an API route, and registered as an LLM tool in the
LangGraph agent (Phase 7) without change. All tools are read-only.
"""

from collections import Counter
from datetime import datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import Event
from threatloom.db.repositories.events import EventRepository
from threatloom.db.repositories.windows import WindowRepository
from threatloom.ml.features import action_name

MAX_EVENTS = 500
_TEXT_LIMIT = 160  # attacker-controlled strings (user agents, error messages) are truncated


class EventView(BaseModel):
    event_time: datetime
    identity_key: str
    action: str
    aws_region: str | None
    source_ip: str | None
    user_agent: str | None
    error_code: str | None
    read_only: bool | None


def _clip(value: str | None) -> str | None:
    return value if value is None or len(value) <= _TEXT_LIMIT else value[:_TEXT_LIMIT] + "…"


def to_view(e: Event) -> EventView:
    return EventView(
        event_time=e.event_time,
        identity_key=e.identity_key,
        action=action_name(e.event_source, e.event_name),
        aws_region=e.aws_region,
        source_ip=e.source_ip,
        user_agent=_clip(e.user_agent),
        error_code=e.error_code,
        read_only=e.read_only,
    )


async def query_events(
    session: AsyncSession,
    *,
    identity_key: str | None = None,
    action: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    errors_only: bool = False,
    limit: int = 100,
) -> list[EventView]:
    """Search CloudTrail events, newest first (at most 500)."""
    rows = await EventRepository(session).search(
        identity_key=identity_key,
        action=action,
        start=start,
        end=end,
        errors_only=errors_only,
        limit=min(limit, MAX_EVENTS),
    )
    return [to_view(e) for e in rows]


class HourSummary(BaseModel):
    window_start: datetime
    n_events: int
    n_errors: int
    top_actions: list[tuple[str, int]]
    regions: list[str]
    source_ips: list[str]
    user_agents: list[str]
    xgboost_score: float | None = None
    isoforest_score: float | None = None
    alert: bool | None = None


class Timeline(BaseModel):
    identity_key: str
    start: datetime | None
    end: datetime | None
    n_events: int
    hours: list[HourSummary]


def summarise_hour(window_start: datetime, events: list[Event]) -> HourSummary:
    actions = Counter(action_name(e.event_source, e.event_name) for e in events)
    return HourSummary(
        window_start=window_start,
        n_events=len(events),
        n_errors=sum(e.error_code is not None for e in events),
        top_actions=actions.most_common(8),
        regions=sorted({e.aws_region for e in events if e.aws_region}),
        source_ips=sorted({e.source_ip for e in events if e.source_ip})[:10],
        user_agents=sorted({c for e in events if (c := _clip(e.user_agent))})[:5],
    )


async def get_timeline(
    session: AsyncSession,
    identity_key: str,
    start: datetime | None = None,
    end: datetime | None = None,
) -> Timeline:
    """Hour-by-hour activity of one identity, joined with model scores where available."""
    events = await EventRepository(session).for_identity(identity_key, start, end)
    by_hour: dict[datetime, list[Event]] = {}
    for e in events:
        by_hour.setdefault(e.event_time.replace(minute=0, second=0, microsecond=0), []).append(e)
    scores = {
        w.window_start: w
        for w in await WindowRepository(session).for_identity(identity_key, start, end)
    }
    hours = []
    for hour, hour_events in sorted(by_hour.items()):
        summary = summarise_hour(hour, hour_events)
        if (w := scores.get(hour)) is not None:
            summary.xgboost_score = round(w.xgboost_score, 4)
            summary.isoforest_score = round(w.isoforest_score, 4)
            summary.alert = w.alert
        hours.append(summary)
    return Timeline(
        identity_key=identity_key, start=start, end=end, n_events=len(events), hours=hours
    )


class IdentityScore(BaseModel):
    identity_key: str
    windows_scored: int
    alerts: int
    max_xgboost_score: float | None
    max_isoforest_score: float | None
    worst_window: datetime | None
    model_versions: dict[str, Any] | None


async def score_identity(
    session: AsyncSession,
    identity_key: str,
    start: datetime | None = None,
    end: datetime | None = None,
) -> IdentityScore:
    """How anomalous has this identity been? Uses the stored per-window model scores."""
    windows = await WindowRepository(session).for_identity(identity_key, start, end)
    if not windows:
        return IdentityScore(
            identity_key=identity_key,
            windows_scored=0,
            alerts=0,
            max_xgboost_score=None,
            max_isoforest_score=None,
            worst_window=None,
            model_versions=None,
        )
    worst = max(windows, key=lambda w: (w.xgboost_score, w.isoforest_score))
    return IdentityScore(
        identity_key=identity_key,
        windows_scored=len(windows),
        alerts=sum(w.alert for w in windows),
        max_xgboost_score=round(max(w.xgboost_score for w in windows), 4),
        max_isoforest_score=round(max(w.isoforest_score for w in windows), 4),
        worst_window=worst.window_start,
        model_versions=worst.model_versions,
    )
