"""CLI entry point.

  python -m patchpulse run                 # collect + enrich + notify + purge
  python -m patchpulse collect [--group vulns|feeds] [--source nvd]
  python -m patchpulse enrich [--max 64]
  python -m patchpulse notify
"""
from __future__ import annotations

import argparse
import logging
import sys

from .ai import build_pool
from .collect import run_collect
from .config import Settings
from .db import SupabaseREST
from .enrich import Enricher
from .net import make_client
from .notify import FcmNotifier, run_notifications
from .sources import build_sources


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="patchpulse")
    parser.add_argument("command", choices=["run", "collect", "enrich", "notify", "purge"])
    parser.add_argument("--group", action="append", help="source group: vulns, feeds")
    parser.add_argument("--source", action="append", help="single source id, e.g. nvd or feed:openai-news")
    parser.add_argument("--max", type=int, default=400, help="max items to enrich")
    parser.add_argument("--enrich-minutes", type=float, default=8, help="time budget for AI enrichment")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    log = logging.getLogger("patchpulse")

    settings = Settings.from_env()
    with make_client() as http:
        db = SupabaseREST(settings.supabase_url, settings.supabase_key, http)
        categories = db.select("categories", {"select": "id,slug,parent_id,name_en,match_rules", "is_active": "eq.true"})

        if args.command in ("run", "collect"):
            new = run_collect(db, http, build_sources(settings), categories,
                              groups=set(args.group or []), only=set(args.source or []))
            log.info("collect: %d new items", new)

        if args.command in ("run", "enrich"):
            Enricher(db, build_pool(settings, http), categories).run(
                max_items=args.max, time_budget=args.enrich_minutes * 60)

        if args.command in ("run", "notify"):
            notifier = FcmNotifier(settings.firebase_service_account_json, http) if settings.firebase_service_account_json else None
            run_notifications(db, notifier)

        if args.command in ("run", "purge"):
            db.rpc("purge_old_data")
    return 0


if __name__ == "__main__":
    sys.exit(main())
