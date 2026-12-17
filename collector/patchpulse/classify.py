"""Rule-based category classification driven by categories.match_rules in the database."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .models import RawItem

STRUCTURED_FIRST_TYPES = {"vuln", "patch", "release", "eol"}


@dataclass
class CategoryRule:
    slug: str
    keyword_re: re.Pattern[str] | None = None
    ecosystems: set[str] = field(default_factory=set)
    packages: list[str] = field(default_factory=list)
    cpe_prefixes: list[str] = field(default_factory=list)
    repos: set[str] = field(default_factory=set)

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "CategoryRule":
        rules = row.get("match_rules") or {}
        keywords = [k for k in rules.get("keywords", []) if k]
        keyword_re = None
        if keywords:
            keyword_re = re.compile(r"(?<![\w])(?:" + "|".join(keywords) + r")(?![\w])", re.IGNORECASE)
        cpes = []
        for c in rules.get("cpe", []):
            c = c.lower()
            cpes.append(c if ":" in c else c + ":")
        return cls(
            slug=row["slug"],
            keyword_re=keyword_re,
            ecosystems={e.lower() for e in rules.get("ecosystems", [])},
            packages=[p.lower() for p in rules.get("packages", [])],
            cpe_prefixes=cpes,
            repos={r.lower() for r in rules.get("repos", [])},
        )

    def matches_package(self, name: str) -> bool:
        for p in self.packages:
            if p.endswith("*"):
                if name.startswith(p[:-1]):
                    return True
            elif name == p:
                return True
        return False


class Classifier:
    def __init__(self, category_rows: Iterable[dict[str, Any]]):
        self.rules = [CategoryRule.from_row(r) for r in category_rows]
        self.slugs = {r.slug for r in self.rules}

    def classify(self, item: RawItem) -> list[str]:
        found: set[str] = {s for s in item.default_categories if s in self.slugs}
        if item.is_kev and "kev" in self.slugs:
            found.add("kev")

        packages = [(str(a.get("ecosystem") or "").lower(), str(a.get("package") or "").lower()) for a in item.affected]
        cpes = [c.lower() for c in item.cpes]
        repo = (item.repo or "").lower()

        structured = False
        for rule in self.rules:
            hit = False
            if packages and (any(eco in rule.ecosystems for eco, _ in packages)
                             or any(rule.matches_package(pkg) for _, pkg in packages)):
                hit = True
            elif cpes and any(c.startswith(prefix) for c in cpes for prefix in rule.cpe_prefixes):
                hit = True
            elif repo and repo in rule.repos:
                hit = True
            if hit:
                found.add(rule.slug)
                structured = True

        # Free-text matching: always for news-like items, otherwise only as a fallback.
        if not structured or item.type not in STRUCTURED_FIRST_TYPES:
            text = f"{item.title}\n{item.description[:2500]}"
            for rule in self.rules:
                if rule.keyword_re and rule.keyword_re.search(text):
                    found.add(rule.slug)

        return sorted(found)
