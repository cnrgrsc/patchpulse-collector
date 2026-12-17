"""NVD CVE API 2.0 — newly published CVEs."""
from __future__ import annotations

import logging
import time
from datetime import timedelta

import httpx

from ..models import RawItem, normalize_severity, severity_from_cvss, utcnow
from .base import parse_dt

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def _fmt(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _best_metric(metrics: dict) -> tuple[float | None, str | None]:
    for key in METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData", {})
        score = data.get("baseScore")
        sev = data.get("baseSeverity") or primary.get("baseSeverity")
        return (float(score) if score is not None else None), normalize_severity(sev)
    return None, None


def _cpes(cve: dict) -> list[str]:
    out: list[str] = []
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                if not match.get("vulnerable"):
                    continue
                parts = (match.get("criteria") or "").split(":")
                if len(parts) > 4:
                    vp = f"{parts[3]}:{parts[4]}".lower()
                    if vp not in out:
                        out.append(vp)
    return out[:30]


def parse_cve(cve: dict) -> RawItem | None:
    if (cve.get("vulnStatus") or "").lower() == "rejected":
        return None
    cve_id = cve["id"]
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, sev = _best_metric(cve.get("metrics", {}) or {})
    first_sentence = desc.split(". ")[0][:160] if desc else ""
    return RawItem(
        source_id="nvd",
        external_id=cve_id,
        type="vuln",
        title=f"{cve_id}: {first_sentence}" if first_sentence else cve_id,
        description=desc,
        url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        published_at=parse_dt(cve.get("published")),
        identifiers=[cve_id],
        severity=sev or severity_from_cvss(score),
        cvss=score,
        is_kev="cisaExploitAdd" in cve,
        refs=[r["url"] for r in (cve.get("references") or [])[:20] if r.get("url")],
        cpes=_cpes(cve),
        raw={"vulnStatus": cve.get("vulnStatus"), "weaknesses": cve.get("weaknesses")},
    )


class NvdSource:
    id = "nvd"
    name = "NVD"
    kind = "vuln"
    group = "vulns"

    def __init__(self, api_key: str | None):
        self.api_key = api_key

    def fetch(self, http: httpx.Client, cursor: str | None) -> tuple[list[RawItem], str | None]:
        now = utcnow()
        start = parse_dt(cursor) or now - timedelta(days=1)
        start = max(start, now - timedelta(days=100))  # API max range is 120 days
        headers = {"apiKey": self.api_key} if self.api_key else {}
        pause = 1.0 if self.api_key else 6.5  # public rate limits

        items: list[RawItem] = []
        index = 0
        while True:
            params = {
                "pubStartDate": _fmt(start),
                "pubEndDate": _fmt(now),
                "resultsPerPage": PAGE_SIZE,
                "startIndex": index,
            }
            resp = http.get(NVD_URL, params=params, headers=headers, timeout=60)
            resp.raise_for_status()
            data = resp.json()
            for entry in data.get("vulnerabilities", []):
                item = parse_cve(entry.get("cve", {}))
                if item:
                    items.append(item)
            index += data.get("resultsPerPage", PAGE_SIZE) or PAGE_SIZE
            if index >= data.get("totalResults", 0):
                break
            time.sleep(pause)

        log.info("nvd: %d CVEs since %s", len(items), start.isoformat())
        # Overlap by one hour so late-indexed CVEs are not missed (dedup handles repeats).
        return items, (now - timedelta(hours=1)).isoformat()
