"""Provider pool with priority order, per-key cooldowns and automatic failover."""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Protocol

import httpx

from ..config import Settings
from .providers import (GeminiProvider, OpenAICompatibleProvider, ProviderError, RateLimited, TruncatedResponse,
                        snippet)

log = logging.getLogger(__name__)


class Provider(Protocol):
    name: str

    def complete_json(self, system: str, user: str) -> str: ...


class AllProvidersExhausted(Exception):
    def __init__(self, message: str, *, truncated: bool = False):
        super().__init__(message)
        self.truncated = truncated  # at least one provider ran out of output tokens: try a smaller batch


@dataclass
class Slot:
    provider: Provider
    cooldown_until: float = 0.0
    disabled: bool = False


_FENCE_RE = re.compile(r"```(?:json|JSON)?[ \t]*\r?\n?(.*?)```", re.S)
_THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)


def parse_json_text(text: str | None) -> Any:
    """Parse model output that should be JSON but may be wrapped in prose, ``` fences or <think> blocks."""
    text = _THINK_RE.sub("", (text or "").lstrip("\ufeff")).strip()
    if not text:
        raise ValueError("empty response")
    fenced = _FENCE_RE.search(text)
    if fenced and fenced.group(1).strip():
        text = fenced.group(1).strip()
    elif text.startswith("```"):  # opening fence without a closing one (truncated)
        text = text.split("\n", 1)[1] if "\n" in text else ""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
        end = max(text.rfind("}"), text.rfind("]"))
        if start >= 0 and end > start:
            return json.loads(text[start : end + 1])
        raise


class ProviderPool:
    def __init__(self, providers: list[Provider], max_wait: float = 20.0):
        self.slots = [Slot(p) for p in providers]
        self.max_wait = max_wait

    def __bool__(self) -> bool:
        return bool(self.slots)

    def complete_json(self, system: str, user: str, validate: Callable[[Any], Any]) -> tuple[Any, str]:
        """Try providers in priority order; returns (validated_result, provider_name)."""
        truncated = False
        for _round in range(2):
            for slot in self.slots:
                if slot.disabled or slot.cooldown_until > time.monotonic():
                    continue
                name = slot.provider.name
                text = None
                try:
                    text = slot.provider.complete_json(system, user)
                    return validate(parse_json_text(text)), name
                except TruncatedResponse as e:
                    truncated = True
                    slot.cooldown_until = time.monotonic() + (e.retry_after or 5)
                    log.warning("%s", e)
                except RateLimited as e:
                    slot.cooldown_until = time.monotonic() + (e.retry_after or 60)
                    log.warning("%s rate limited, cooling down", name)
                except ProviderError as e:
                    if e.fatal:
                        slot.disabled = True
                        log.error("%s disabled for this run: %s", name, e)
                    else:
                        slot.cooldown_until = time.monotonic() + (e.retry_after or 30)
                        log.warning("%s error: %s", name, e)
                except httpx.HTTPError as e:
                    slot.cooldown_until = time.monotonic() + 30
                    log.warning("%s network error: %s", name, e)
                except (ValueError, KeyError, TypeError) as e:
                    # Keep the raw text in the log: it is the only way to see what the model actually sent.
                    slot.cooldown_until = time.monotonic() + 10
                    log.warning("%s returned invalid output: %s | raw=%s", name, e, snippet(text))

            # Everything is cooling down: wait for the soonest slot if it's close.
            waiting = [s.cooldown_until for s in self.slots if not s.disabled]
            if not waiting:
                break
            delay = min(waiting) - time.monotonic()
            if delay > self.max_wait:
                break
            time.sleep(max(delay, 1))
        raise AllProvidersExhausted("no AI provider available right now", truncated=truncated)


def build_pool(settings: Settings, http: httpx.Client) -> ProviderPool:
    providers: list[Provider] = []
    for i, key in enumerate(settings.gemini_keys):
        providers.append(GeminiProvider(http, key, settings.gemini_model, label=f"gemini#{i + 1}"))
    for i, key in enumerate(settings.groq_keys):
        # gpt-oss is a reasoning model: keep thinking short so the JSON fits in the output budget.
        extra = {"reasoning_effort": "low"} if "gpt-oss" in settings.groq_model else None
        providers.append(OpenAICompatibleProvider(http, f"groq#{i + 1}", "https://api.groq.com/openai/v1", key,
                                                  settings.groq_model, json_mode=False, extra_body=extra))
    for i, key in enumerate(settings.github_models_tokens):
        providers.append(OpenAICompatibleProvider(http, f"github-models#{i + 1}", "https://models.github.ai/inference",
                                                  key, settings.github_models_model))
    for i, key in enumerate(settings.openrouter_keys):
        providers.append(OpenAICompatibleProvider(http, f"openrouter#{i + 1}", "https://openrouter.ai/api/v1", key,
                                                  settings.openrouter_model, json_mode=False,
                                                  extra_headers={"X-Title": "PatchPulse"},
                                                  # Free reasoning models otherwise think for minutes and
                                                  # spend the whole output budget before writing any JSON.
                                                  extra_body={"reasoning": {"effort": "low", "exclude": True}}))
    for i, key in enumerate(settings.mistral_keys):
        providers.append(OpenAICompatibleProvider(http, f"mistral#{i + 1}", "https://api.mistral.ai/v1", key, settings.mistral_model))
    if settings.cloudflare_account_id:
        base = f"https://api.cloudflare.com/client/v4/accounts/{settings.cloudflare_account_id}/ai/v1"
        for i, key in enumerate(settings.cloudflare_tokens):
            providers.append(OpenAICompatibleProvider(http, f"cloudflare#{i + 1}", base, key, settings.cloudflare_model, json_mode=False))
    log.info("AI providers: %s", ", ".join(p.name for p in providers) or "none")
    return ProviderPool(providers)
