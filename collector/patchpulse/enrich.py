"""AI enrichment: bilingual (TR/EN) titles, summaries and details for pending items."""
from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any

from .ai import AllProvidersExhausted, ProviderPool
from .db import SupabaseREST
from .models import ITEM_TYPES, SEVERITIES

log = logging.getLogger(__name__)

PROMPT_VERSION = "v2"

SYSTEM_PROMPT = """You are the editor of PatchPulse, a mobile app that alerts software developers and IT
professionals about security vulnerabilities, patches, new releases, AI announcements and breaches.

For every input item write clear, factual, neutral copy in BOTH English and Turkish.
Rules:
- Use ONLY facts present in the input. Never invent versions, CVSS scores, dates, vendors or fixes.
- Turkish must be natural technical Turkish. Keep technical terms (CVE, RCE, XSS, SDK, API, product names) as-is.
- title_*: max 90 characters, no clickbait, no trailing period. Include the product name.
- summary_*: 1-2 sentences, max 260 characters: what happened and why it matters.
- detail_*: 3-6 short plain-text paragraphs or "• " bullet lines (no markdown headings) covering, when known:
  what it is, impact / who is affected, affected and fixed versions, what to do now.
- category_slugs: choose 0-4 slugs ONLY from the provided category list that clearly apply.
  Never add a product's category unless that product is named (a Joomla plugin is "cms", not "wordpress").
- For items whose input type is "news", also return "type": one of
  vuln, patch, release, ai, breach, news  — and "severity" (none/low/medium/high/critical) only if the text states it clearly.
- relevant: false when the item is not about software, IT, security, AI or the tech industry
  (e.g. a personal post about birds, food, travel or politics with no tech angle), and also for
  entertainment: films, TV series, trailers, reviews, celebrities, box office, game reviews or game
  sales. A breach, outage or security issue AT an entertainment company stays relevant. Otherwise true.

Respond with a single JSON object: {"items": [ {"id": <int>, "relevant": true, "title_en": "", "title_tr": "",
"summary_en": "", "summary_tr": "", "detail_en": "", "detail_tr": "", "category_slugs": [], "type": "...",
"severity": "..."} ]}
Return one entry per input id."""

TEXT_FIELDS = ("title_en", "title_tr", "summary_en", "summary_tr", "detail_en", "detail_tr")


def _item_input(row: dict[str, Any]) -> dict[str, Any]:
    affected = []
    for a in (row.get("affected") or [])[:6]:
        parts = [a.get("ecosystem"), a.get("package"), a.get("vulnerable") and f"vulnerable {a['vulnerable']}",
                 a.get("patched") and f"fixed {a['patched']}"]
        affected.append(" ".join(p for p in parts if p))
    data = {
        "id": row["id"],
        "type": row["type"],
        "title": row["title_en"],
        "text": (row.get("raw_description") or "")[:1500],
        "identifiers": row.get("identifiers") or [],
        "severity": row.get("severity"),
        "actively_exploited": row.get("is_kev") or False,
    }
    if affected:
        data["affected"] = affected
    return data


def _hash(inp: dict[str, Any]) -> str:
    payload = {k: v for k, v in inp.items() if k != "id"}
    raw = PROMPT_VERSION + json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def _clean(entry: dict[str, Any], input_type: str, allowed_slugs: set[str]) -> dict[str, Any] | None:
    out: dict[str, Any] = {"id": int(entry["id"])}
    for f in TEXT_FIELDS:
        v = entry.get(f)
        if not isinstance(v, str) or not v.strip():
            if f.startswith(("title", "summary")):
                return None
            v = ""
        out[f] = v.strip()[: 4000 if f.startswith("detail") else 400]
    out["category_slugs"] = [s for s in (entry.get("category_slugs") or []) if s in allowed_slugs][:4]
    # Only an explicit false hides an item; a missing or odd value keeps it visible.
    out["relevant"] = entry.get("relevant") is not False
    if input_type == "news":
        if entry.get("type") in ITEM_TYPES:
            out["type"] = entry["type"]
        if entry.get("severity") in SEVERITIES:
            out["severity"] = entry["severity"]
    return out


class Enricher:
    def __init__(self, db: SupabaseREST, pool: ProviderPool, categories: list[dict[str, Any]], batch_size: int = 8):
        self.db = db
        self.pool = pool
        self.batch_size = batch_size  # an output-token overflow is retried in halves, see _process
        self.allowed = {c["slug"] for c in categories}
        # Sub-topics (third level) are assigned by rules; listing them would only lengthen the prompt.
        top = {c.get("id") for c in categories if not c.get("parent_id")}
        self.category_list = "\n".join(f"{c['slug']}: {c['name_en']}" for c in categories
                                       if c.get("parent_id") and (not top or c["parent_id"] in top))

    def run(self, max_items: int = 400, time_budget: float = 8 * 60) -> int:
        """Enrich up to max_items, most important first, stopping when the time budget is spent
        so the workflow finishes well inside its timeout (Actions bills whole minutes)."""
        if not self.pool:
            log.warning("enrich: no AI providers configured, skipping")
            return 0
        # Priority order lives in the database: KEV, critical/high vulns, news & releases, then the rest.
        try:
            rows = self.db.rpc("items_to_enrich", {"p_limit": max_items}) or []
        except RuntimeError as e:
            if "items_to_enrich" not in str(e):
                raise
            # Database not migrated yet (0005): keep enriching in the old order rather than stop.
            log.warning("enrich: items_to_enrich() missing, apply migration 0005; using the old queue")
            rows = self.db.select("items", {
                "select": "id,type,severity,is_kev,title_en,raw_description,identifiers,affected,sort_at",
                "ai_status": "eq.pending", "order": "severity.desc,sort_at.desc,id.desc", "limit": str(max_items),
            })
        deadline = time.monotonic() + time_budget
        done = 0
        for i in range(0, len(rows), self.batch_size):
            if time.monotonic() > deadline:
                log.info("enrich: time budget spent, %d items left for the next run", len(rows) - i)
                break
            try:
                done += self._process(rows[i : i + self.batch_size])
            except AllProvidersExhausted:
                log.warning("enrich: providers exhausted, stopping after %d items", done)
                break
        log.info("enrich: %d items enriched", done)
        return done

    def _process(self, rows: list[dict[str, Any]]) -> int:
        """Enrich a batch; if every provider ran out of output tokens, retry it in halves."""
        try:
            return self._batch(rows)
        except AllProvidersExhausted as e:
            if not e.truncated or len(rows) < 2:
                raise
            mid = len(rows) // 2
            log.info("enrich: output truncated, retrying as batches of %d and %d", mid, len(rows) - mid)
            return self._process(rows[:mid]) + self._process(rows[mid:])

    def _batch(self, rows: list[dict[str, Any]]) -> int:
        inputs = {r["id"]: _item_input(r) for r in rows}
        types = {r["id"]: r["type"] for r in rows}
        hashes = {rid: _hash(inp) for rid, inp in inputs.items()}

        results: dict[int, dict[str, Any]] = {}
        cached = self.db.select("ai_cache", {
            "select": "content_hash,result,provider",
            "content_hash": f"in.({','.join(hashes.values())})",
        })
        by_hash = {c["content_hash"]: c for c in cached}
        for rid, h in hashes.items():
            if h in by_hash:
                results[rid] = {**by_hash[h]["result"], "id": rid, "provider": by_hash[h].get("provider")}

        todo = [inputs[rid] for rid in inputs if rid not in results]
        if todo:
            user = json.dumps({"categories": self.category_list, "items": todo}, ensure_ascii=False)

            def validate(data: Any) -> dict[int, dict[str, Any]]:
                entries = data.get("items") if isinstance(data, dict) else data
                if not isinstance(entries, list):
                    raise ValueError("expected a list of items")
                out = {}
                for e in entries:
                    if not isinstance(e, dict) or "id" not in e:
                        continue
                    rid = int(e["id"])
                    if rid in inputs and (clean := _clean(e, types[rid], self.allowed)):
                        out[rid] = clean
                if not out:
                    raise ValueError("no valid items in response")
                return out

            fresh, provider = self.pool.complete_json(SYSTEM_PROMPT, user, validate)
            cache_rows = []
            for rid, entry in fresh.items():
                entry["provider"] = provider
                results[rid] = entry
                cache_rows.append({"content_hash": hashes[rid], "provider": provider,
                                   "result": {k: v for k, v in entry.items() if k not in ("id", "provider")}})
            self.db.upsert("ai_cache", cache_rows, on_conflict="content_hash")

        if results:
            self.db.rpc("apply_enrichment", {"p_items": list(results.values())})
        missing = [rid for rid in inputs if rid not in results]
        if missing:
            self.db.rpc("bump_ai_attempts", {"p_ids": missing})
        return len(results)
