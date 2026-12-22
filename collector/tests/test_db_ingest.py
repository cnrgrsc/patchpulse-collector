"""Database integration tests for the collector RPCs.

They need a throwaway Postgres (CI starts one as a service container):

    PATCHPULSE_TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/postgres

The schema is rebuilt from supabase/migrations on every run, so NEVER point this
at a real project. Without the variable the tests are skipped.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import unittest
from urllib.parse import urlparse

from patchpulse.classify import Classifier
from patchpulse.sources.nvd import parse_cve

ROOT = pathlib.Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "supabase" / "migrations"
STUB = ROOT / "supabase" / "tests" / "supabase_stub.sql"
FIXTURE = pathlib.Path(__file__).with_name("fixtures") / "nvd_CVE-2021-44228.json"
DB_URL = os.environ.get("PATCHPULSE_TEST_DATABASE_URL")

try:
    import psycopg
except ImportError:  # only needed for this module
    psycopg = None


def _ingest_function_from(migration: str) -> str:
    """The `create or replace function public.ingest_items` statement of a migration file."""
    sql = (MIGRATIONS / migration).read_text(encoding="utf-8")
    m = re.search(r"create or replace function public\.ingest_items\(.*?\n\$\$;", sql, re.S)
    assert m, f"ingest_items not found in {migration}"
    return m.group(0)


class DbTestsConfiguredTest(unittest.TestCase):
    def test_db_tests_are_not_silently_skipped_in_ci(self):
        if os.environ.get("PATCHPULSE_REQUIRE_DB_TESTS") == "1":
            self.assertTrue(DB_URL, "PATCHPULSE_TEST_DATABASE_URL is not set")
            self.assertIsNotNone(psycopg, "psycopg is not installed")


@unittest.skipUnless(DB_URL and psycopg, "set PATCHPULSE_TEST_DATABASE_URL (and install psycopg) to run DB tests")
class IngestItemsDbTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        host = urlparse(DB_URL).hostname or ""
        if "supabase" in host or host not in ("localhost", "127.0.0.1", "postgres"):
            raise unittest.SkipTest(f"refusing to rebuild the schema on non-local host {host!r}")
        cls.conn = psycopg.connect(DB_URL, autocommit=True)
        with cls.conn.cursor() as cur:
            cur.execute("drop schema if exists public cascade; drop schema if exists auth cascade; create schema public;")
            cur.execute(STUB.read_text(encoding="utf-8"))
            for path in sorted(MIGRATIONS.glob("*.sql")):
                sql = path.read_text(encoding="utf-8")
                if "extension if not exists pg_cron" in sql:
                    continue  # scheduling only; pg_cron / pg_net / vault exist on Supabase, not in plain Postgres
                cur.execute(sql)
            cur.execute("select slug, match_rules from public.categories where parent_id is not null")
            cls.classifier = Classifier([{"slug": s, "match_rules": r} for s, r in cur.fetchall()])

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()

    def _nvd_payload(self) -> dict:
        item = parse_cve(json.loads(FIXTURE.read_text(encoding="utf-8")))
        item.category_slugs = self.classifier.classify(item)
        payload = item.to_payload()
        self.assertIsNotNone(payload["raw"], "NVD items carry a raw payload; that is the path that used to fail")
        return payload

    def _ingest(self, cur, payloads: list[dict]) -> list[tuple[int, bool]]:
        cur.execute("select item_id, is_new from public.ingest_items(%s::jsonb)", (json.dumps(payloads),))
        return cur.fetchall()

    def test_real_nvd_cve_is_written(self):
        payload = self._nvd_payload()
        with self.conn.cursor() as cur:
            [(item_id, is_new)] = self._ingest(cur, [payload])
            self.assertTrue(is_new)

            cur.execute("select type, severity, cvss, identifiers, url, category_slugs from public.items where id = %s",
                        (item_id,))
            type_, severity, cvss, identifiers, url, slugs = cur.fetchone()
            self.assertEqual(type_, "vuln")
            self.assertEqual(severity, "critical")
            self.assertEqual(float(cvss), 10.0)
            self.assertIn("CVE-2021-44228", identifiers)
            self.assertEqual(url, "https://nvd.nist.gov/vuln/detail/CVE-2021-44228")

            cur.execute("select count(*) from public.item_raw where item_id = %s and source_id = 'nvd'", (item_id,))
            self.assertEqual(cur.fetchone()[0], 1)

            cur.execute("""select coalesce(array_agg(c.slug order by c.slug), '{}') from public.item_categories ic
                           join public.categories c on c.id = ic.category_id where ic.item_id = %s""", (item_id,))
            self.assertEqual(sorted(slugs), cur.fetchone()[0], "items.category_slugs must mirror item_categories")
            self.assertEqual(sorted(slugs), sorted(payload["category_slugs"]))

            # Same CVE again (e.g. from the next run, or from GHSA/KEV): merged, raw payload upserted.
            [(again_id, again_new)] = self._ingest(cur, [payload])
            self.assertEqual(again_id, item_id)
            self.assertFalse(again_new)
            cur.execute("select count(*) from public.items where identifiers && array['CVE-2021-44228']")
            self.assertEqual(cur.fetchone()[0], 1)

    def _vuln(self, cve: str, source: str, **extra) -> dict:
        return {"source_id": source, "external_id": f"{source}:{cve}", "type": "vuln", "title": cve,
                "description": "", "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "published_at": "2024-01-01T00:00:00+00:00", "identifiers": [cve], "severity": "high",
                "cvss": 8.1, "is_kev": False, "affected": [], "refs": [], "raw": None,
                "category_slugs": [], **extra}

    def test_kev_flip_notifies_again(self):
        """An old, already-announced CVE that lands in CISA KEV must alert again."""
        cve = "CVE-2099-0001"
        with self.conn.cursor() as cur:
            cur.execute("insert into public.sources (id, name, kind) values ('nvd', 'NVD', 'vuln'), "
                        "('cisa_kev', 'KEV', 'vuln') on conflict do nothing")
            [(item_id, _)] = self._ingest(cur, [self._vuln(cve, "nvd")])
            cur.execute("update public.items set notified_at = now(), ai_status = 'done' where id = %s", (item_id,))

            [(same_id, is_new)] = self._ingest(cur, [self._vuln(cve, "cisa_kev", is_kev=True,
                                                                category_slugs=["kev"])])
            self.assertEqual(same_id, item_id)
            self.assertFalse(is_new)
            cur.execute("select is_kev, kev_at is not null, notified_at from public.items where id = %s", (item_id,))
            self.assertEqual(cur.fetchone(), (True, True, None))

            cur.execute("select id from public.items_to_notify(500)")
            self.assertIn(item_id, [r[0] for r in cur.fetchall()], "old CVE that just became KEV is not queued")

            # Seeing it in KEV again later must not re-alert.
            cur.execute("update public.items set notified_at = now() where id = %s", (item_id,))
            self._ingest(cur, [self._vuln(cve, "cisa_kev", is_kev=True)])
            cur.execute("select notified_at is not null from public.items where id = %s", (item_id,))
            self.assertTrue(cur.fetchone()[0])

    def test_feed_paging_does_not_skip_equal_timestamps(self):
        """KEV entries share a date-only timestamp; keyset paging must still return all of them."""
        with self.conn.cursor() as cur:
            cur.execute("insert into public.sources (id, name, kind) values ('paging', 'P', 'news') on conflict do nothing")
            payloads = [{"source_id": "paging", "external_id": f"p{i}", "type": "news", "title": f"paging item {i}",
                         "url": f"https://example.com/paging/{i}", "published_at": "2099-06-01T00:00:00+00:00",
                         "identifiers": [], "category_slugs": []} for i in range(5)]
            ids = sorted((r[0] for r in self._ingest(cur, payloads)), reverse=True)

            seen, before, before_id = [], None, None
            for _ in range(5):
                cur.execute("select id, sort_at from public.feed(p_before => %s, p_before_id => %s, p_limit => 2)",
                            (before, before_id))
                page = [r for r in cur.fetchall() if r[0] in ids]
                if not page:
                    break
                seen += [r[0] for r in page]
                before_id, before = page[-1]
            self.assertEqual(seen, ids)

    def test_irrelevant_items_are_hidden(self):
        with self.conn.cursor() as cur:
            cur.execute("insert into public.sources (id, name, kind) values ('hide', 'H', 'ai') on conflict do nothing")
            rows = [{"source_id": "hide", "external_id": f"h{i}", "type": "ai", "title": f"hide {i}",
                     "url": f"https://example.com/hide/{i}", "published_at": "2099-03-01T00:00:00+00:00",
                     "identifiers": [], "category_slugs": []} for i in range(3)]
            off, on, unknown = [r[0] for r in self._ingest(cur, rows)]
            texts = {"title_en": "t", "title_tr": "t", "summary_en": "s", "summary_tr": "s"}
            cur.execute("select public.apply_enrichment(%s::jsonb)", (json.dumps([
                {"id": off, "relevant": False, **texts},
                {"id": on, "relevant": True, **texts},
                {"id": unknown, **texts},  # older cached results have no "relevant"
            ]),))
            cur.execute("select id, hidden from public.items where id = any(%s) order by id", ([off, on, unknown],))
            self.assertEqual(dict(cur.fetchall()), {off: True, on: False, unknown: False})
            cur.execute("select id from public.feed(p_limit => 100)")
            ids = [r[0] for r in cur.fetchall()]
            self.assertNotIn(off, ids)
            self.assertIn(on, ids)

    def test_enrich_queue_priority(self):
        with self.conn.cursor() as cur:
            cur.execute("insert into public.sources (id, name, kind) values ('prio', 'P', 'vuln') on conflict do nothing")
            now = "2099-01-01T00:00:00+00:00"
            rows = [
                {**self._vuln("CVE-2099-1001", "prio", severity="low"), "published_at": now},
                {**self._vuln("CVE-2099-1002", "prio", severity="critical"), "published_at": now},
                {"source_id": "prio", "external_id": "n1", "type": "news", "title": "news",
                 "url": "https://example.com/prio-news", "published_at": now, "identifiers": [], "category_slugs": []},
                {**self._vuln("CVE-2099-1003", "prio", severity="medium", is_kev=True), "published_at": now},
                {**self._vuln("CVE-2099-1004", "prio", severity="medium"),
                 "published_at": "2000-01-01T00:00:00+00:00"},  # too old: never queued
            ]
            ids = [r[0] for r in self._ingest(cur, rows)]
            cur.execute("select id from public.items_to_enrich(1000)")
            order = [r[0] for r in cur.fetchall() if r[0] in ids]
            low, critical, news, kev, old = ids
            self.assertEqual(order, [kev, critical, news, low])
            self.assertNotIn(old, order)

    def _cat(self, cur, *slugs: str) -> list[int]:
        cur.execute("select id from public.categories where slug = any(%s)", (list(slugs),))
        return [r[0] for r in cur.fetchall()]

    def test_subtopics_roll_up_and_can_be_followed_alone(self):
        """Django lives in Frameworks but is part of Python: "Python" includes it, "Django" is only itself."""
        with self.conn.cursor() as cur:
            cur.execute("insert into public.sources (id, name, kind) values ('sub', 'S', 'release') on conflict do nothing")
            rows = [{"source_id": "sub", "external_id": s, "type": "release", "title": f"subtopic {s} 1.0",
                     "url": f"https://example.com/sub/{s}", "published_at": "2099-02-01T00:00:00+00:00",
                     "identifiers": [], "category_slugs": [s]} for s in ("django", "python", "postgresql")]
            django, python, postgres = [r[0] for r in self._ingest(cur, rows)]
            mine = {django, python, postgres}

            def feed(*slugs):
                cur.execute("select id from public.feed(p_category_ids => %s, p_query => 'subtopic')", (self._cat(cur, *slugs),))
                return {r[0] for r in cur.fetchall()} & mine

            self.assertEqual(feed("django"), {django})
            self.assertEqual(feed("python"), {django, python})
            self.assertEqual(feed("databases"), {postgres})
            self.assertEqual(feed("infra"), {postgres}, "third level must roll up to the group")

            # Notifications reach followers of every level.
            cur.execute("update public.items set ai_status = 'done' where id = any(%s)", (list(mine),))
            cur.execute("select id, category_slugs from public.items_to_notify(500)")
            slugs = {r[0]: set(r[1]) for r in cur.fetchall()}
            self.assertEqual(slugs[django], {"django", "frameworks", "python", "languages"})
            self.assertEqual(slugs[postgres], {"postgresql", "databases", "infra"})

            cur.execute("select kind, key, n from public.search_facets('subtopic')")
            facets = {(k, key): n for k, key, n in cur.fetchall()}
            self.assertEqual(facets[("type", "release")], 3)
            self.assertEqual(facets[("category", "django")], 1)
            cur.execute("select key, n from public.search_facets('subtopic', %s) where kind = 'type'",
                        (self._cat(cur, "python"),))
            self.assertEqual(cur.fetchall(), [("release", 2)])

    def test_ai_cannot_add_a_product_that_is_not_named(self):
        with self.conn.cursor() as cur:
            cur.execute("insert into public.sources (id, name, kind) values ('nvd', 'NVD', 'vuln') on conflict do nothing")
            rows = [self._vuln("CVE-2099-3001", "nvd", description="PiGallery2 allows resource exhaustion."),
                    self._vuln("CVE-2099-3002", "nvd", description="A Drupal module allows XSS.")]
            wrong, right = [r[0] for r in self._ingest(cur, rows)]
            texts = {"title_en": "Drupal issue", "title_tr": "t", "summary_en": "s", "summary_tr": "s"}
            cur.execute("select public.apply_enrichment(%s::jsonb)", (json.dumps([
                {"id": i, "category_slugs": ["cms", "drupal", "php", "kev"], **texts} for i in (wrong, right)]),))
            cur.execute("select id, category_slugs from public.items where id = any(%s)", ([wrong, right],))
            got = {r[0]: set(r[1]) for r in cur.fetchall()}
            self.assertEqual(got[wrong], {"php"})
            self.assertEqual(got[right], {"php", "cms", "drupal"})

    def test_classifier_and_sql_rules_agree(self):
        """match_rules run both in Python (collector) and in Postgres (AI guard, backfill)."""
        samples = ["Cisco IOS 15.2 flaw", "iOS 26.2 released", "See https://github.com/x/y", "GitHub Copilot update",
                   "django-allauth 65 fixes a bug", "FortiGate and FortiOS", "llama.cpp b1", "MCP server",
                   "Joomla! extension", "PostgreSQL 18.1", "chromium", "Jackson-databind", "C++ and .NET 10", "sapling",
                   "react-carplay", "a reactive library", "vue3-admin", "Spring Data Neo4j", "offspring database"]
        with self.conn.cursor() as cur:
            cur.execute("select slug, match_rules from public.categories where strict and match_rules ? 'keywords'")
            for slug, rules in cur.fetchall():
                py = next(r for r in self.classifier.rules if r.slug == slug).keyword_re
                for s in samples:
                    cur.execute("select public.rule_names(%s::jsonb, %s)", (json.dumps(rules), s))
                    self.assertEqual(cur.fetchone()[0], bool(py.search(s)), f"{slug}: {s}")

    def test_previous_definition_reproduces_42702(self):
        """Guards the test itself: the 0003 definition must fail exactly like production did."""
        old = _ingest_function_from("20261211000003_expand_topics_and_visuals.sql")
        payload = {**self._nvd_payload(), "external_id": "CVE-2021-44228-regression"}
        with self.assertRaises(psycopg.errors.AmbiguousColumn) as ctx:
            with self.conn.transaction(), self.conn.cursor() as cur:  # rolled back by the exception
                cur.execute(old)
                self._ingest(cur, [payload])
        self.assertIn("item_id", str(ctx.exception))
        # The rollback restored the fixed function. Checked inside a transaction that is rolled
        # back too, so this test leaves no Log4j row behind for test_real_nvd_cve_is_written.
        with self.conn.transaction(), self.conn.cursor() as cur:
            self.assertEqual(len(self._ingest(cur, [payload])), 1)
            raise psycopg.Rollback()


if __name__ == "__main__":
    unittest.main()
