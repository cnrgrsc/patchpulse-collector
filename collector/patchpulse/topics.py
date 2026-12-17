"""FCM topic naming. Must stay in sync with app/lib/services/push_service.dart.

Format: {lang}__{category_slug}__{type}[__{severity}]
  - severity suffix only for type "vuln"
  - example: tr__dotnet__vuln__critical, en__openai__ai
"""
from __future__ import annotations

LANGS = ("tr", "en")
VULN_SEVERITIES = ("low", "medium", "high", "critical")
MAX_TOPICS_PER_CONDITION = 5


def severity_bucket(severity: str | None) -> str:
    return severity if severity in VULN_SEVERITIES else "low"


def topic(lang: str, slug: str, item_type: str, severity: str | None = None) -> str:
    base = f"{lang}__{slug}__{item_type}"
    return f"{base}__{severity_bucket(severity)}" if item_type == "vuln" else base


def topics_for_item(lang: str, slugs: list[str], item_type: str, severity: str | None) -> list[str]:
    return [topic(lang, s, item_type, severity) for s in sorted(set(slugs))]


def conditions(topics: list[str]) -> list[str]:
    """FCM conditions allow up to 5 topics; OR-ing them delivers once per device within a condition."""
    out = []
    for i in range(0, len(topics), MAX_TOPICS_PER_CONDITION):
        chunk = topics[i : i + MAX_TOPICS_PER_CONDITION]
        out.append(" || ".join(f"'{t}' in topics" for t in chunk))
    return out
