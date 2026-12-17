"""GitHub Advisory Database — reviewed advisories for package ecosystems (npm, pip, NuGet, ...)."""
from __future__ import annotations

import logging
from datetime import timedelta

import httpx

from ..models import RawItem, normalize_severity, severity_from_cvss, utcnow
from .base import parse_dt

log = logging.getLogger(__name__)

API_URL = "https://api.github.com/advisories"
MAX_PAGES = 10


def _score(adv: dict) -> float | None:
    sev = adv.get("cvss_severities") or {}
    for key in ("cvss_v4", "cvss_v3"):
        score = (sev.get(key) or {}).get("score")
        if score:
            return float(score)
    score = (adv.get("cvss") or {}).get("score")
    return float(score) if score else None


def _patched(vuln: dict) -> str | None:
    fp = vuln.get("first_patched_version")
    if isinstance(fp, dict):
        return fp.get("identifier")
    return fp


def parse_advisory(adv: dict) -> RawItem:
    ghsa = adv["ghsa_id"]
    ids = [ghsa]
    if adv.get("cve_id"):
        ids.append(adv["cve_id"])
    score = _score(adv)
    affected = []
    for v in adv.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        affected.append({
            "ecosystem": (pkg.get("ecosystem") or "").lower(),
            "package": pkg.get("name"),
            "vulnerable": v.get("vulnerable_version_range"),
            "patched": _patched(v),
        })
    return RawItem(
        source_id="ghsa",
        external_id=ghsa,
        type="vuln",
        title=adv.get("summary") or ghsa,
        description=adv.get("description") or "",
        url=adv.get("html_url"),
        published_at=parse_dt(adv.get("published_at")),
        identifiers=ids,
        severity=normalize_severity(adv.get("severity")) or severity_from_cvss(score),
        cvss=score,
        affected=affected,
        refs=[r for r in (adv.get("references") or []) if isinstance(r, str)][:20],
        raw={"cwes": adv.get("cwes"), "source_code_location": adv.get("source_code_location")},
    )


class GithubAdvisorySource:
    id = "ghsa"
    name = "GitHub Advisory Database"
    kind = "vuln"
    group = "vulns"

    def __init__(self, token: str | None):
        self.token = token

    def fetch(self, http: httpx.Client, cursor: str | None) -> tuple[list[RawItem], str | None]:
        since = parse_dt(cursor) or utcnow() - timedelta(days=2)
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        params = {
            "type": "reviewed",
            "sort": "published",
            "direction": "desc",
            "per_page": 100,
            "published": f">={since.strftime('%Y-%m-%d')}",
        }
        items: list[RawItem] = []
        url: str | None = API_URL
        pages = 0
        while url and pages < MAX_PAGES:
            resp = http.get(url, params=params if pages == 0 else None, headers=headers)
            resp.raise_for_status()
            for adv in resp.json():
                if adv.get("withdrawn_at"):
                    continue
                items.append(parse_advisory(adv))
            url = resp.links.get("next", {}).get("url")
            pages += 1

        log.info("ghsa: %d advisories since %s", len(items), since.date())
        newest = max((i.published_at for i in items if i.published_at), default=None)
        return items, (newest or since).isoformat()
