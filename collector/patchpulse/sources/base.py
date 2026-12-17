from __future__ import annotations

from datetime import datetime, timezone
from typing import Protocol

import httpx

from ..models import RawItem


class Source(Protocol):
    id: str
    name: str
    kind: str
    group: str  # "vulns" | "feeds"

    def fetch(self, http: httpx.Client, cursor: str | None) -> tuple[list[RawItem], str | None]:
        """Return new items and the cursor to store for the next run."""
        ...


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        try:
            dt = datetime.strptime(v[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt
