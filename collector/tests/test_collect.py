"""run_collect must only advance a source's cursor after its items were ingested."""
from __future__ import annotations

import unittest

from patchpulse.collect import run_collect
from patchpulse.models import RawItem


class FakeSource:
    group = "vulns"
    kind = "vuln"

    def __init__(self, source_id: str, items: list[RawItem], cursor: str = "2026-12-11T10:00:00+00:00"):
        self.id = self.name = source_id
        self._items, self._cursor = items, cursor

    def fetch(self, http, cursor):
        return self._items, self._cursor


class BrokenFetchSource(FakeSource):
    def fetch(self, http, cursor):
        raise RuntimeError("HTTP 503 from upstream")


class FakeDB:
    """Records writes; ingest fails for items whose source_id is in fail_sources."""

    def __init__(self, fail_sources: set[str] = frozenset(), cursors: dict[str, str] | None = None):
        self.fail_sources = fail_sources
        self.cursors = dict(cursors or {})
        self.updates: list[tuple[str, dict]] = []
        self.ingested: list[dict] = []

    def upsert(self, table, rows, on_conflict=None):
        pass

    def select(self, table, params):
        return [{"id": k, "is_active": True, "last_cursor": v} for k, v in self.cursors.items()]

    def rpc(self, name, params):
        assert name == "ingest_items"
        items = params["p_items"]
        if any(i["source_id"] in self.fail_sources for i in items):
            raise RuntimeError('400 {"code":"42702","message":"column reference \\"item_id\\" is ambiguous"}')
        self.ingested.extend(items)
        return [{"item_id": n, "is_new": True} for n, _ in enumerate(items)]

    def update(self, table, filters, values):
        assert table == "sources"
        source_id = filters["id"].removeprefix("eq.")
        self.updates.append((source_id, values))
        if "last_cursor" in values:
            self.cursors[source_id] = values["last_cursor"]


def vuln(source_id: str, n: int) -> RawItem:
    return RawItem(source_id, f"CVE-2026-{n}", "vuln", f"CVE-2026-{n}", identifiers=[f"CVE-2026-{n}"])


class CursorTest(unittest.TestCase):
    OLD = "2026-12-01T00:00:00+00:00"
    NEW = "2026-12-11T10:00:00+00:00"

    def run_with(self, sources, fail_sources=frozenset()):
        db = FakeDB(fail_sources, cursors={s.id: self.OLD for s in sources})
        run_collect(db, http=None, sources=sources, categories=[])
        return db

    def test_cursor_unchanged_when_ingest_fails(self):
        db = self.run_with([FakeSource("nvd", [vuln("nvd", 1), vuln("nvd", 2)], self.NEW)], fail_sources={"nvd"})
        self.assertEqual(db.cursors["nvd"], self.OLD)
        [(source_id, values)] = db.updates
        self.assertEqual(source_id, "nvd")
        self.assertNotIn("last_cursor", values)
        self.assertEqual(values["last_status"], "error")
        self.assertIn("42702", values["last_error"])

    def test_cursor_unchanged_when_a_later_chunk_fails(self):
        # 150 items = two ingest chunks; the first succeeds, the second fails -> whole source retried next run.
        items = [vuln("ghsa", n) for n in range(150)]

        class FlakyDB(FakeDB):
            calls = 0

            def rpc(self, name, params):
                FlakyDB.calls += 1
                if FlakyDB.calls == 2:
                    raise RuntimeError("timeout")
                return super().rpc(name, params)

        db = FlakyDB(cursors={"ghsa": self.OLD})
        run_collect(db, http=None, sources=[FakeSource("ghsa", items, self.NEW)], categories=[])
        self.assertEqual(db.cursors["ghsa"], self.OLD)
        self.assertNotIn("last_cursor", db.updates[-1][1])

    def test_cursor_unchanged_when_fetch_fails(self):
        db = self.run_with([BrokenFetchSource("cisa_kev", [])])
        self.assertEqual(db.cursors["cisa_kev"], self.OLD)
        self.assertNotIn("last_cursor", db.updates[0][1])

    def test_one_failure_does_not_block_other_sources(self):
        sources = [FakeSource("nvd", [vuln("nvd", 1)], self.NEW), FakeSource("feed:x", [vuln("feed:x", 2)], self.NEW)]
        db = self.run_with(sources, fail_sources={"nvd"})
        self.assertEqual(db.cursors["nvd"], self.OLD)
        self.assertEqual(db.cursors["feed:x"], self.NEW)
        self.assertEqual([i["source_id"] for i in db.ingested], ["feed:x"])


if __name__ == "__main__":
    unittest.main()
