"""AI output parsing and provider failover, with the response shapes seen in production."""
from __future__ import annotations

import json
import unittest
from unittest import mock

import httpx

from patchpulse.ai.pool import AllProvidersExhausted, ProviderPool, parse_json_text
from patchpulse.ai.providers import EmptyResponse, OpenAICompatibleProvider, TruncatedResponse

GOOD = {"items": [{"id": 1, "title_tr": "Başlık"}]}


def chat_response(content, finish="stop", status=200) -> httpx.Response:
    body = {"choices": [{"index": 0, "finish_reason": finish, "message": {"role": "assistant", "content": content}}]}
    return httpx.Response(status, json=body, request=httpx.Request("POST", "https://models.github.ai/inference"))


def provider_with(*responses) -> tuple[OpenAICompatibleProvider, mock.Mock]:
    http = mock.Mock()
    http.post.side_effect = list(responses)
    return OpenAICompatibleProvider(http, "github-models#1", "https://models.github.ai/inference", "t", "m"), http


class ParseJsonTextTest(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(parse_json_text(json.dumps(GOOD)), GOOD)

    def test_json_code_fence(self):
        self.assertEqual(parse_json_text("```json\n" + json.dumps(GOOD, indent=2) + "\n```"), GOOD)

    def test_bare_fence_with_prose_around(self):
        text = "Here are the summaries:\n```\n" + json.dumps(GOOD) + "\n```\nLet me know if you need more."
        self.assertEqual(parse_json_text(text), GOOD)

    def test_unclosed_fence(self):
        self.assertEqual(parse_json_text("```json\n" + json.dumps(GOOD)), GOOD)

    def test_think_block_and_bom(self):
        self.assertEqual(parse_json_text("﻿<think>reasoning {not json}</think>\n" + json.dumps(GOOD)), GOOD)

    def test_empty_is_a_clear_error(self):
        for empty in ("", "   \n", None):
            with self.assertRaises(ValueError) as ctx:
                parse_json_text(empty)
            self.assertEqual(str(ctx.exception), "empty response")
        with self.assertRaises(ValueError):
            parse_json_text("```json\n```")


class OpenAICompatibleProviderTest(unittest.TestCase):
    def test_empty_content_is_retried_without_json_mode(self):
        provider, http = provider_with(chat_response(""), chat_response("```json\n" + json.dumps(GOOD) + "\n```"))
        self.assertEqual(parse_json_text(provider.complete_json("s", "u")), GOOD)
        first, second = (c.kwargs["json"] for c in http.post.call_args_list)
        self.assertEqual(first["response_format"], {"type": "json_object"})
        self.assertNotIn("response_format", second)

    def test_empty_twice_raises_with_details(self):
        provider, _ = provider_with(chat_response(None), chat_response(""))
        with self.assertRaises(EmptyResponse) as ctx:
            provider.complete_json("s", "u")
        self.assertIn("finish_reason=stop", str(ctx.exception))
        self.assertIn('"choices"', str(ctx.exception))  # raw body is logged

    def test_content_filter_is_not_retried(self):
        provider, http = provider_with(chat_response(None, finish="content_filter"))
        with self.assertRaises(EmptyResponse) as ctx:
            provider.complete_json("s", "u")
        self.assertTrue(ctx.exception.fatal)
        self.assertEqual(http.post.call_count, 1)

    def test_truncated_output(self):
        provider, _ = provider_with(chat_response('{"items": [{"id": 1, "summary_en": "cut o', finish="length"))
        with self.assertRaises(TruncatedResponse):
            provider.complete_json("s", "u")

    def test_empty_content_with_length_finish_is_truncated(self):
        provider, _ = provider_with(chat_response("", finish="length"))
        with self.assertRaises(TruncatedResponse):
            provider.complete_json("s", "u")

    def test_oversized_request_is_reported_as_truncated(self):
        provider, _ = provider_with(chat_response("", status=413))
        with self.assertRaises(TruncatedResponse):
            provider.complete_json("s", "u")


class FakeProvider:
    def __init__(self, name, *results):
        self.name, self.results, self.calls = name, list(results), 0

    def complete_json(self, system, user):
        self.calls += 1
        r = self.results.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


class PoolTest(unittest.TestCase):
    def test_groq_pool_uses_plain_json_prompt(self):
        from patchpulse.ai.pool import build_pool
        from patchpulse.config import Settings

        settings = Settings(supabase_url="url", supabase_key="key", groq_keys=["key"])
        pool = build_pool(settings, mock.Mock())

        self.assertFalse(pool.slots[0].provider.json_mode)

    def test_falls_back_after_503_and_empty_output(self):
        from patchpulse.ai.providers import ProviderError

        gemini = FakeProvider("gemini#1", ProviderError("gemini#1: HTTP 503", retry_after=30))
        github = FakeProvider("github-models#1", EmptyResponse("github-models#1: empty content", retry_after=60))
        groq = FakeProvider("groq#1", "```json\n" + json.dumps(GOOD) + "\n```")
        result, name = ProviderPool([gemini, github, groq], max_wait=0).complete_json("s", "u", lambda d: d)
        self.assertEqual((result, name), (GOOD, "groq#1"))

    def test_invalid_output_logs_raw_text(self):
        bad = FakeProvider("github-models#1", "")
        with self.assertLogs("patchpulse.ai.pool", level="WARNING") as logs, self.assertRaises(AllProvidersExhausted):
            ProviderPool([bad], max_wait=0).complete_json("s", "u", lambda d: d)
        self.assertTrue(any("empty response" in line and "raw=" in line for line in logs.output))

    def test_truncation_is_reported(self):
        cut = FakeProvider("github-models#1", TruncatedResponse("cut", retry_after=60))
        with self.assertRaises(AllProvidersExhausted) as ctx:
            ProviderPool([cut], max_wait=0).complete_json("s", "u", lambda d: d)
        self.assertTrue(ctx.exception.truncated)


class EnricherSplitTest(unittest.TestCase):
    def test_queue_comes_from_priority_rpc(self):
        """Ordering lives in items_to_enrich (tested against Postgres in test_db_ingest)."""
        from patchpulse.enrich import Enricher

        enricher = Enricher.__new__(Enricher)
        enricher.db = mock.Mock()
        enricher.db.rpc.return_value = []
        enricher.pool = mock.Mock()
        enricher.batch_size = 4

        self.assertEqual(enricher.run(max_items=123), 0)
        self.assertEqual(enricher.db.rpc.call_args.args, ("items_to_enrich", {"p_limit": 123}))

    def test_stops_when_time_budget_is_spent(self):
        from patchpulse.enrich import Enricher

        enricher = Enricher.__new__(Enricher)
        enricher.db = mock.Mock()
        enricher.db.rpc.return_value = [{"id": i} for i in range(20)]
        enricher.pool = mock.Mock()
        enricher.batch_size = 4
        enricher._process = mock.Mock(return_value=4)

        self.assertEqual(enricher.run(time_budget=-1), 0)
        enricher._process.assert_not_called()

    def test_truncated_batch_is_split(self):
        from patchpulse.enrich import Enricher

        enricher = Enricher.__new__(Enricher)
        sizes = []

        def batch(rows):
            sizes.append(len(rows))
            if len(rows) > 2:
                raise AllProvidersExhausted("cut", truncated=True)
            return len(rows)

        enricher._batch = batch
        self.assertEqual(enricher._process([{"id": i} for i in range(8)]), 8)
        self.assertEqual(sizes, [8, 4, 2, 2, 4, 2, 2])


if __name__ == "__main__":
    unittest.main()
