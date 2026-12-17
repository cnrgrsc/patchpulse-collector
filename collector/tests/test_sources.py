"""Source parsing: pre-release filtering, the feed list itself, and endoflife.date."""
from __future__ import annotations

import re
import unittest
from datetime import date

from patchpulse.sources.endoflife import parse_product
from patchpulse.sources.feeds import BRANCH_PREFIX_RE, FEEDS, PRERELEASE_RE, VERSION_RE, is_entertainment


class PrereleaseTest(unittest.TestCase):
    def test_prereleases_are_skipped(self):
        for title in ["v3.16.0a3", "v3.14.0b1", "v3.14.0rc2", "php-8.6.1RC1", "4.1.0-preview2",
                      "3.15.0-269.0.dev", "v19.0.0-beta.1", "Next.js 15.2.0-canary.3", "v2.0.0-rc.1",
                      "VS Code Insiders", "1.0.0 alpha"]:
            self.assertIsNotNone(PRERELEASE_RE.search(title), title)

    def test_stable_releases_are_kept(self):
        for title in ["v3.15.3", "PHP 8.6.0", "go1.27.5", "4.0.10", "v22.12.0", "Kotlin 2.3.0",
                      "Spring Boot v4.0.1", "React v19.1.0", "jdk-28", "Flutter 3.40.0"]:
            self.assertIsNone(PRERELEASE_RE.search(title), title)

    def test_github_titles_need_a_version(self):
        for junk in ["ciflow/xpu/209843: Update", "b13403", "swift-DEVELOPMENT-SNAPSHOT-2026-12-11-a",
                     "main-latest"]:
            self.assertIsNone(VERSION_RE.search(junk), junk)
        for ok in ["v3.15.3", "go1.27.5", "PHP 8.6.0", "jdk-28.0.1"]:
            self.assertIsNotNone(VERSION_RE.search(ok), ok)

    def test_go_branch_prefix_removed(self):
        self.assertEqual(BRANCH_PREFIX_RE.sub("", "[release-branch.go1.27] go1.27.5"), "go1.27.5")


class FeedListTest(unittest.TestCase):
    def test_keys_unique_and_safe(self):
        keys = [f.key for f in FEEDS]
        self.assertEqual(len(keys), len(set(keys)), "duplicate feed key")
        for k in keys:
            self.assertRegex(k, r"^[a-z0-9:/._-]+$")

    def test_https_only(self):
        for f in FEEDS:
            self.assertTrue(f.url.startswith("https://"), f.url)


SAMPLE = {
    "result": {
        "label": "Node.js",
        "links": {"html": "https://endoflife.date/nodejs"},
        "releases": [
            {"name": "26", "label": "26 (LTS)", "eolFrom": "2029-04-30", "latest": {"name": "26.15.0"}},
            {"name": "20", "label": "20 (LTS)", "eolFrom": "2027-01-20", "latest": {"name": "20.30.0"}},
            {"name": "18", "label": "18 (LTS)", "eolFrom": "2027-01-01", "latest": {"name": "18.25.0"}},
            {"name": "16", "label": "16", "eolFrom": "2026-12-01"},
            {"name": "x", "label": "x", "eolFrom": None},
        ],
    }
}


class EntertainmentFilterTest(unittest.TestCase):
    """General tech sites mix in film / TV pieces; those must not reach the feed."""

    def test_entertainment_is_dropped(self):
        for title, url in [
            ("GTA VI had the biggest game launch in US history", "https://www.theverge.com/entertainment/1058062/gta-6"),
            ("A majestic Aslan is front and center in new Magician's Nephew trailer", "https://arstechnica.com/culture/2026/12/x"),
            ("Apex Legends filmi geliyor: Kimin çekeceği belli oldu", "https://www.donanimhaber.com/x"),
            ("Harry Potter Filmleri İzleme Sırası", "https://shiftdelete.net/x"),
            ("Stranger Things dizisi 6. sezon fragmanı yayınlandı", "https://www.webtekno.com/x"),
            ("Marvel, Avengers: Doomsday ile dibi gördü", "https://www.donanimhaber.com/x"),
        ]:
            self.assertTrue(is_entertainment(title, url), title)

    def test_tech_is_kept(self):
        for title, url in [
            ("Spotify now lets users upload and stream their own audio", "https://www.theverge.com/tech/1/x"),
            ("Apple TV yazılım güncellemesi güvenlik açığını kapatıyor", "https://www.webtekno.com/x"),
            ("Python'da dizi ve liste farkı", "https://www.webtekno.com/x"),
            ("Nvidia RTX 6090 incelemesi", "https://www.donanimhaber.com/x"),
        ]:
            self.assertFalse(is_entertainment(title, url), title)

    def test_only_general_tech_sites_are_filtered(self):
        general = {f.key for f in FEEDS if f.general}
        self.assertIn("theverge", general)
        self.assertIn("donanimhaber", general)
        self.assertNotIn("therecord", general)  # "film school hacked" is a breach story there


class EndOfLifeTest(unittest.TestCase):
    def test_only_cycles_near_eol(self):
        items = parse_product("nodejs", SAMPLE, ("nodejs",), date(2026, 12, 17))
        self.assertEqual([i.external_id for i in items], ["nodejs:20", "nodejs:18"])
        first = items[0]
        self.assertEqual(first.type, "eol")
        self.assertIn("eol", first.default_categories)
        self.assertIn("nodejs", first.default_categories)
        self.assertIn("2027-01-20", first.title)
        self.assertIn("20.30.0", first.description)

    def test_urls_differ_per_cycle(self):
        """ingest_items merges identifier-less items by URL; each cycle needs its own."""
        items = parse_product("nodejs", SAMPLE, ("nodejs",), date(2026, 12, 17))
        self.assertEqual(len({i.url for i in items}), len(items))

    def test_recently_passed_is_reported(self):
        items = parse_product("nodejs", SAMPLE, ("nodejs",), date(2027, 1, 5))
        old = next(i for i in items if i.external_id == "nodejs:18")
        self.assertTrue(re.search(r"reached end of life", old.title))


if __name__ == "__main__":
    unittest.main()
