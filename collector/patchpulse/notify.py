"""Push notifications via Firebase Cloud Messaging (HTTP v1) to topic conditions."""
from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .db import SupabaseREST
from .topics import LANGS, conditions, topics_for_item

log = logging.getLogger(__name__)

SEVERITY_LABEL = {
    "tr": {"critical": "KRİTİK", "high": "Yüksek", "medium": "Orta", "low": "Düşük"},
    "en": {"critical": "CRITICAL", "high": "High", "medium": "Medium", "low": "Low"},
}
TYPE_LABEL = {
    "tr": {"vuln": "Zafiyet", "patch": "Yama", "release": "Yeni sürüm", "ai": "AI", "breach": "Siber saldırı",
           "eol": "Destek sonu", "news": "Haber"},
    "en": {"vuln": "Vulnerability", "patch": "Patch", "release": "Release", "ai": "AI", "breach": "Breach",
           "eol": "End of life", "news": "News"},
}


def build_message(item: dict[str, Any], lang: str) -> tuple[str, str]:
    title = (item.get(f"title_{lang}") or item.get("title_en") or "").strip()
    body = (item.get(f"summary_{lang}") or item.get("summary_en") or "").strip()
    if item["type"] == "vuln" and item.get("severity") in SEVERITY_LABEL[lang]:
        prefix = SEVERITY_LABEL[lang][item["severity"]]
        if item.get("is_kev"):
            prefix += " · " + ("Aktif sömürülüyor" if lang == "tr" else "Actively exploited")
    else:
        prefix = TYPE_LABEL[lang].get(item["type"], "")
    return f"{prefix}: {title}"[:150], body[:240]


class FcmNotifier:
    SCOPE = "https://www.googleapis.com/auth/firebase.messaging"

    def __init__(self, service_account_json: str, http: httpx.Client):
        from google.oauth2 import service_account  # lazy: optional dependency at import time

        info = json.loads(service_account_json)
        self.project_id = info["project_id"]
        self.credentials = service_account.Credentials.from_service_account_info(info, scopes=[self.SCOPE])
        self.http = http

    def _token(self) -> str:
        if not self.credentials.valid:
            from google.auth.transport.requests import Request

            self.credentials.refresh(Request())
        return self.credentials.token

    def send(self, condition: str, title: str, body: str, data: dict[str, str]) -> bool:
        # One item can go out in several conditions (max 5 topics each), so a device following
        # both a topic and its parent may receive it twice. The same tag / collapse id makes the
        # second copy replace the first instead of showing a duplicate.
        collapse = f"item-{data.get('item_id', '')}"
        message = {
            "message": {
                "condition": condition,
                "notification": {"title": title, "body": body},
                "data": data,
                "android": {"priority": "high", "collapse_key": collapse,
                            "notification": {"channel_id": "alerts", "tag": collapse}},
                "apns": {"headers": {"apns-collapse-id": collapse}, "payload": {"aps": {"sound": "default"}}},
            }
        }
        resp = self.http.post(
            f"https://fcm.googleapis.com/v1/projects/{self.project_id}/messages:send",
            json=message,
            headers={"Authorization": f"Bearer {self._token()}"},
        )
        if resp.status_code >= 400:
            log.warning("fcm: %s %s", resp.status_code, resp.text[:300])
            return False
        return True


def run_notifications(db: SupabaseREST, notifier: FcmNotifier | None, limit: int = 100) -> int:
    if notifier is None:
        log.info("notify: FCM not configured, skipping")
        return 0
    items = db.rpc("items_to_notify", {"p_limit": limit}) or []
    sent_ids = []
    failed_items = 0
    for item in items:
        slugs = item.get("category_slugs") or []
        delivered = True
        if slugs:
            for lang in LANGS:
                title, body = build_message(item, lang)
                topics = topics_for_item(lang, slugs, item["type"], item.get("severity"))
                for cond in conditions(topics):
                    if not notifier.send(cond, title, body, {"item_id": str(item["id"]), "type": item["type"]}):
                        delivered = False
        if delivered:
            # Items without categories are marked too, so they aren't retried forever.
            sent_ids.append(item["id"])
        else:
            failed_items += 1
    if sent_ids:
        db.rpc("mark_notified", {"p_ids": sent_ids})
    log.info("notify: marked %d items; %d will be retried", len(sent_ids), failed_items)
    return len(sent_ids)
