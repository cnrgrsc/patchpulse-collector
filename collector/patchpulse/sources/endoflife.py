"""End-of-life warnings from endoflife.date (API v1).

One item per release cycle ("Node.js 20"), created when its end of life is near:
from WARN_BEFORE days ahead until GRACE_AFTER days after. The external id is stable,
so later runs merge into the same item instead of creating a new one, and the
first-seen time stays as published_at (ingest keeps the earliest date).
"""
from __future__ import annotations

import logging
from datetime import date, datetime, timedelta, timezone

import httpx

from ..models import RawItem, utcnow

log = logging.getLogger(__name__)

API = "https://endoflife.date/api/v1/products/{product}"
WARN_BEFORE = timedelta(days=60)
GRACE_AFTER = timedelta(days=7)

# endoflife.date product id -> PatchPulse topic slugs ("eol" is always added).
PRODUCTS: dict[str, tuple[str, ...]] = {
    "nodejs": ("nodejs",),
    "python": ("python",),
    "dotnet": ("dotnet",),
    "go": ("go",),
    "php": ("php",),
    "ruby": ("ruby",),
    "eclipse-temurin": ("java",),
    "kotlin": ("kotlin",),
    "django": ("django",),
    "rails": ("rails",),
    "laravel": ("laravel",),
    "symfony": ("symfony",),
    "spring-boot": ("spring",),
    "angular": ("angular",),
    "vue": ("vue",),
    "nextjs": ("nextjs",),
    "electron": ("electron",),
    "kubernetes": ("containers",),
    "docker-engine": ("containers",),
    "postgresql": ("databases",),
    "mysql": ("databases",),
    "mongodb": ("databases",),
    "redis": ("databases",),
    "nginx": ("web-servers",),
    "ubuntu": ("linux",),
    "debian": ("linux",),
    "rhel": ("linux",),
    "windows": ("windows",),
    "windows-server": ("windows",),
    "macos": ("apple",),
    "android": ("android",),
}


def _date(value) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def parse_product(product: str, data: dict, categories: tuple[str, ...], today: date) -> list[RawItem]:
    result = data.get("result") or {}
    label = result.get("label") or product
    page = (result.get("links") or {}).get("html") or f"https://endoflife.date/{product}"
    items: list[RawItem] = []
    for rel in result.get("releases") or []:
        eol = _date(rel.get("eolFrom"))
        if eol is None or not (today - GRACE_AFTER <= eol <= today + WARN_BEFORE):
            continue
        name = str(rel.get("name") or "")
        rel_label = rel.get("label") or name
        latest = (rel.get("latest") or {}).get("name")
        passed = eol <= today
        title = (f"{label} {rel_label} reached end of life on {eol.isoformat()}" if passed
                 else f"{label} {rel_label} reaches end of life on {eol.isoformat()}")
        lines = [
            f"{label} {rel_label} {'stopped receiving' if passed else 'stops receiving'} security fixes on {eol.isoformat()}.",
            "Upgrade to a supported release to keep getting security patches.",
        ]
        if latest:
            lines.append(f"Last release in this line: {latest}.")
        items.append(RawItem(
            source_id="endoflife",
            external_id=f"{product}:{name}",
            type="eol",
            title=title,
            description="\n".join(lines),
            # Unique per cycle: ingest merges identifier-less items that share a URL.
            url=f"{page}#{name}",
            # First sighting; ingest keeps the earliest published_at on later merges.
            published_at=datetime.combine(min(today, eol), datetime.min.time(), tzinfo=timezone.utc),
            default_categories=["eol", *categories],
        ))
    return items


class EndOfLifeSource:
    id = "endoflife"
    name = "endoflife.date"
    kind = "eol"
    group = "feeds"

    def fetch(self, http: httpx.Client, cursor: str | None) -> tuple[list[RawItem], str | None]:
        today = utcnow().date()
        # Dates move slowly: once a day is plenty.
        if cursor and cursor[:10] == today.isoformat():
            return [], cursor
        items: list[RawItem] = []
        for product, categories in PRODUCTS.items():
            try:
                resp = http.get(API.format(product=product), timeout=30)
                resp.raise_for_status()
                items.extend(parse_product(product, resp.json(), categories, today))
            except (httpx.HTTPError, ValueError) as e:  # one missing product must not stop the rest
                log.warning("endoflife: %s skipped: %s", product, e)
        log.info("endoflife: %d cycles near end of life", len(items))
        return items, today.isoformat()
