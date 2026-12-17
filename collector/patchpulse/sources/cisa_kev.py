"""CISA Known Exploited Vulnerabilities catalog."""
from __future__ import annotations

import logging
from datetime import timedelta

import httpx

from ..models import RawItem, utcnow
from .base import parse_dt

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_kev(v: dict) -> RawItem:
    cve_id = v["cveID"]
    desc = v.get("shortDescription", "")
    if v.get("requiredAction"):
        desc += f"\n\nRequired action: {v['requiredAction']}"
    if (v.get("knownRansomwareCampaignUse") or "").lower() == "known":
        desc += "\n\nKnown to be used in ransomware campaigns."
    vendor = (v.get("vendorProject") or "").lower().replace(" ", "_")
    product = (v.get("product") or "").lower().replace(" ", "_")
    return RawItem(
        source_id="cisa_kev",
        external_id=cve_id,
        type="vuln",
        title=f"{cve_id}: {v.get('vulnerabilityName') or (v.get('vendorProject', '') + ' ' + v.get('product', ''))}",
        description=desc,
        url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        published_at=parse_dt(v.get("dateAdded")),
        identifiers=[cve_id],
        severity="high",  # actively exploited: at least high; NVD data may raise it to critical
        is_kev=True,
        cpes=[f"{vendor}:{product}", f"{vendor}:"],
        default_categories=["kev"],
        raw=v,
    )


class CisaKevSource:
    id = "cisa_kev"
    name = "CISA KEV"
    kind = "vuln"
    group = "vulns"

    def fetch(self, http: httpx.Client, cursor: str | None) -> tuple[list[RawItem], str | None]:
        since = (parse_dt(cursor) or utcnow() - timedelta(days=7)).date()
        resp = http.get(KEV_URL, timeout=60)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        items = [parse_kev(v) for v in vulns if (parse_dt(v.get("dateAdded")) or utcnow()).date() >= since]
        log.info("cisa_kev: %d entries since %s", len(items), since)
        newest = max((i.published_at for i in items if i.published_at), default=None)
        return items, (newest.isoformat() if newest else since.isoformat())
