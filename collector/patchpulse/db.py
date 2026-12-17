from __future__ import annotations

from typing import Any

import httpx


class SupabaseREST:
    """Minimal PostgREST client for the collector (uses the secret / service-role key)."""

    def __init__(self, url: str, key: str, http: httpx.Client):
        self.base = url.rstrip("/") + "/rest/v1"
        self.http = http
        self.headers = {"apikey": key, "Content-Type": "application/json"}
        # Legacy service_role keys are JWTs and go in Authorization too; new sb_secret_ keys must not.
        if not key.startswith("sb_"):
            self.headers["Authorization"] = f"Bearer {key}"

    def _check(self, resp: httpx.Response) -> Any:
        if resp.status_code >= 400:
            raise RuntimeError(f"Supabase {resp.request.method} {resp.request.url.path} -> {resp.status_code}: {resp.text[:500]}")
        if not resp.content:
            return None
        return resp.json()

    def rpc(self, fn: str, params: dict[str, Any] | None = None) -> Any:
        resp = self.http.post(f"{self.base}/rpc/{fn}", json=params or {}, headers=self.headers, timeout=120)
        return self._check(resp)

    def select(self, table: str, params: dict[str, str]) -> list[dict[str, Any]]:
        resp = self.http.get(f"{self.base}/{table}", params=params, headers=self.headers)
        return self._check(resp) or []

    def update(self, table: str, filters: dict[str, str], values: dict[str, Any]) -> None:
        resp = self.http.patch(f"{self.base}/{table}", params=filters, json=values, headers=self.headers)
        self._check(resp)

    def upsert(self, table: str, rows: list[dict[str, Any]], on_conflict: str) -> None:
        if not rows:
            return
        headers = {**self.headers, "Prefer": "resolution=merge-duplicates,return=minimal"}
        resp = self.http.post(f"{self.base}/{table}", params={"on_conflict": on_conflict}, json=rows, headers=headers)
        self._check(resp)
