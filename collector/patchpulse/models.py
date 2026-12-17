from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

ITEM_TYPES = ("vuln", "patch", "release", "ai", "breach", "eol", "news")
SEVERITIES = ("none", "low", "medium", "high", "critical")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def severity_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def normalize_severity(value: str | None) -> str | None:
    if not value:
        return None
    v = value.strip().lower()
    if v == "moderate":
        v = "medium"
    return v if v in SEVERITIES else None


_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def strip_html(text: str | None, limit: int = 4000) -> str:
    if not text:
        return ""
    text = _TAG_RE.sub(" ", text)
    text = html.unescape(text)
    return _WS_RE.sub(" ", text).strip()[:limit]


@dataclass
class RawItem:
    source_id: str
    external_id: str
    type: str
    title: str
    description: str = ""
    url: str | None = None
    published_at: datetime | None = None
    identifiers: list[str] = field(default_factory=list)
    severity: str | None = None
    cvss: float | None = None
    is_kev: bool = False
    # [{"ecosystem": "npm", "package": "next", "vulnerable": "< 15.1.2", "patched": "15.1.2"}]
    affected: list[dict[str, Any]] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)  # "vendor:product"
    repo: str | None = None
    default_categories: list[str] = field(default_factory=list)
    raw: dict[str, Any] | None = None
    category_slugs: list[str] = field(default_factory=list)
    image_url: str | None = None  # https only; article image or project avatar

    def to_payload(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "external_id": self.external_id[:500],
            "type": self.type,
            "title": self.title[:500],
            "description": self.description[:8000],
            "url": self.url,
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "identifiers": sorted({i.upper() for i in self.identifiers if i}),
            "severity": self.severity,
            "cvss": self.cvss,
            "is_kev": self.is_kev,
            "affected": self.affected[:50],
            "refs": self.refs[:20],
            "raw": self.raw,
            "category_slugs": self.category_slugs,
            "image_url": self.image_url if (self.image_url or "").startswith("https://") else None,
        }
