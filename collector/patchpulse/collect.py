"""Fetch from every source, classify, and ingest into Supabase."""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx

from .classify import Classifier
from .db import SupabaseREST
from .models import utcnow
from .sources import Source

log = logging.getLogger(__name__)

INGEST_CHUNK = 100
FETCH_WORKERS = 8  # network fetches run in parallel; database writes stay sequential


def run_collect(db: SupabaseREST, http: httpx.Client, sources: list[Source],
                categories: list[dict[str, Any]], groups: set[str] | None = None,
                only: set[str] | None = None) -> int:
    classifier = Classifier(categories)
    selected = [s for s in sources if (not groups or s.group in groups) and (not only or s.id in only)]

    db.upsert("sources", [{"id": s.id, "name": s.name, "kind": s.kind} for s in selected], on_conflict="id")
    state = {r["id"]: r for r in db.select("sources", {"select": "id,is_active,last_cursor"})}

    active = [s for s in selected if state.get(s.id, {}).get("is_active") is not False]

    def fetch(source: Source):
        try:
            return source, source.fetch(http, state.get(source.id, {}).get("last_cursor")), None
        except Exception as e:  # one broken source must not stop the others
            return source, None, e

    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
        results = list(pool.map(fetch, active))

    total_new = 0
    for source, fetched, error in results:
        try:
            if error is not None:
                raise error
            items, cursor = fetched
            for item in items:
                item.category_slugs = classifier.classify(item)
            new = 0
            for i in range(0, len(items), INGEST_CHUNK):
                chunk = [it.to_payload() for it in items[i : i + INGEST_CHUNK]]
                result = db.rpc("ingest_items", {"p_items": chunk}) or []
                new += sum(1 for r in result if r.get("is_new"))
            total_new += new
            db.update("sources", {"id": f"eq.{source.id}"}, {
                "last_cursor": cursor, "last_run_at": utcnow().isoformat(),
                "last_status": "ok", "last_error": None, "last_count": new,
            })
            log.info("%s: %d fetched, %d new", source.id, len(items), new)
        except Exception as e:
            log.error("%s failed: %s", source.id, e, exc_info=error is None)
            db.update("sources", {"id": f"eq.{source.id}"}, {
                "last_run_at": utcnow().isoformat(), "last_status": "error", "last_error": str(e)[:1000],
            })
    return total_new
