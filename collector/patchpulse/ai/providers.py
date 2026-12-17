"""LLM providers. All return raw text that should contain JSON."""
from __future__ import annotations

import httpx


class ProviderError(Exception):
    def __init__(self, message: str, *, retry_after: float | None = None, fatal: bool = False):
        super().__init__(message)
        self.retry_after = retry_after
        self.fatal = fatal


class RateLimited(ProviderError):
    pass


class EmptyResponse(ProviderError):
    """HTTP 200 but no usable text (empty content, content filter, ...)."""


class TruncatedResponse(ProviderError):
    """The model hit its output limit; the JSON is cut off. A smaller batch may fit."""


def snippet(text: str | None, limit: int = 500) -> str:
    """Raw provider output for logs, shortened and on one line."""
    text = (text or "").replace("\n", "\\n")
    return text if len(text) <= limit else text[:limit] + f"...(+{len(text) - limit} chars)"


def _raise_for(resp: httpx.Response, name: str) -> None:
    if resp.status_code < 400:
        return
    retry_after = None
    ra = resp.headers.get("retry-after")
    if ra:
        try:
            retry_after = float(ra)
        except ValueError:
            retry_after = None
    msg = f"{name}: HTTP {resp.status_code} {resp.text[:300]}"
    if resp.status_code == 429:
        raise RateLimited(msg, retry_after=retry_after)
    if resp.status_code == 413:
        raise TruncatedResponse(msg, retry_after=5)
    if resp.status_code in (401, 403, 404):
        raise ProviderError(msg, fatal=True)  # bad key / model: stop using it this run
    raise ProviderError(msg, retry_after=retry_after or 30)


class GeminiProvider:
    def __init__(self, http: httpx.Client, api_key: str, model: str, label: str = "gemini"):
        self.http, self.api_key, self.model, self.name = http, api_key, model, label

    def complete_json(self, system: str, user: str) -> str:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
        }
        resp = self.http.post(url, json=body, headers={"x-goog-api-key": self.api_key}, timeout=120)
        _raise_for(resp, self.name)
        data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            raise ProviderError(f"{self.name}: empty response ({data.get('promptFeedback')})")
        finish = candidates[0].get("finishReason")
        parts = candidates[0].get("content", {}).get("parts", [])
        # Gemini 2.5+ may return "thought" parts; only the answer parts are JSON.
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        if finish in ("SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT"):
            raise EmptyResponse(f"{self.name}: blocked ({finish})", retry_after=300, fatal=True)
        if not text.strip():
            raise EmptyResponse(f"{self.name}: empty content (finishReason={finish})", retry_after=60)
        if finish == "MAX_TOKENS":
            raise TruncatedResponse(f"{self.name}: output truncated at the token limit ({len(text)} chars)", retry_after=5)
        return text


class OpenAICompatibleProvider:
    """Groq, OpenRouter, GitHub Models, Mistral, Cloudflare Workers AI all speak this API."""

    def __init__(self, http: httpx.Client, name: str, base_url: str, api_key: str, model: str,
                 json_mode: bool = True, extra_headers: dict[str, str] | None = None,
                 max_tokens: int = 8192, extra_body: dict | None = None):
        self.http, self.name, self.base_url = http, name, base_url.rstrip("/")
        self.api_key, self.model, self.json_mode = api_key, model, json_mode
        self.extra_headers = extra_headers or {}
        # Explicit: some providers default to a small limit, and reasoning models spend part of
        # it thinking, which cut batches off mid-JSON.
        self.max_tokens = max_tokens
        self.extra_body = extra_body or {}

    def complete_json(self, system: str, user: str) -> str:
        # Some deployments (seen on GitHub Models) answer 200 with empty content when JSON mode
        # is on; retry once without response_format before giving up on this provider.
        attempts = [self.json_mode, False] if self.json_mode else [False, False]
        last: ProviderError | None = None
        for json_mode in attempts:
            try:
                return self._complete(system, user, json_mode)
            except EmptyResponse as e:
                if e.fatal:  # e.g. content filter: same input, same result
                    raise
                last = e
        assert last is not None
        raise last

    def _complete(self, system: str, user: str, json_mode: bool) -> str:
        body = {
            "model": self.model,
            "temperature": 0.2,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            **self.extra_body,
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self.api_key}", **self.extra_headers}
        resp = self.http.post(f"{self.base_url}/chat/completions", json=body, headers=headers, timeout=120)
        _raise_for(resp, self.name)
        try:
            data = resp.json()
        except ValueError:
            raise EmptyResponse(f"{self.name}: non-JSON HTTP body: {snippet(resp.text)}", retry_after=60)
        choices = data.get("choices") or []
        if not choices:
            raise EmptyResponse(f"{self.name}: no choices: {snippet(resp.text)}", retry_after=60)
        choice = choices[0]
        finish = choice.get("finish_reason")
        content = (choice.get("message") or {}).get("content") or ""
        if finish == "content_filter":
            # Retrying the same batch is pointless; let the pool move on to the next provider.
            raise EmptyResponse(f"{self.name}: blocked by content filter: {snippet(resp.text)}", retry_after=300, fatal=True)
        if finish == "length":
            raise TruncatedResponse(f"{self.name}: output truncated at the token limit ({len(content)} chars): "
                                    f"{snippet(content, 200)}", retry_after=5)
        if not content.strip():
            raise EmptyResponse(f"{self.name}: empty content (finish_reason={finish}, json_mode={json_mode}): "
                                f"{snippet(resp.text)}", retry_after=60)
        return content
