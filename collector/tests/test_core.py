import json
import pathlib
import re
import unittest

from patchpulse.classify import Classifier
from patchpulse.models import RawItem, severity_from_cvss, strip_html
from patchpulse.topics import conditions, topics_for_item

SEED = (pathlib.Path(__file__).resolve().parents[2] / "supabase" / "migrations"
        / "20261211000003_expand_topics_and_visuals.sql")


def load_seed_categories():
    """Parse the child rows of the latest category upsert so tests use the real rules."""
    sql = SEED.read_text(encoding="utf-8")
    rows = []
    pattern = re.compile(
        r"\('([a-z0-9-]+)',\s*'([a-z]+)',\s*'[^']*',\s*'[^']*',\s*'[^']*',\s*\d+,"
        r"\s*'#[0-9A-Fa-f]{6}',\s*'[A-Za-z0-9-]*',\s*'(\{.*?\})'\)", re.S)
    for slug, _parent, rules in pattern.findall(sql):
        rows.append({"slug": slug, "match_rules": json.loads(rules)})
    return rows


class ClassifierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = load_seed_categories()
        cls.clf = Classifier(cls.rows)

    def test_seed_parsed(self):
        self.assertGreater(len(self.rows), 90)
        slugs = [r["slug"] for r in self.rows]
        self.assertEqual(len(slugs), len(set(slugs)))

    def test_nuget_advisory(self):
        # Structured match wins: "Windows" in the title must not add the windows topic.
        item = RawItem("ghsa", "GHSA-1", "vuln", "Vulnerability in Foo on Windows",
                       affected=[{"ecosystem": "nuget", "package": "Foo.Bar"}])
        self.assertEqual(self.clf.classify(item), ["dotnet", "nuget"])

    def test_aspnetcore_package(self):
        item = RawItem("ghsa", "GHSA-3", "vuln", "DoS in Kestrel",
                       affected=[{"ecosystem": "nuget", "package": "Microsoft.AspNetCore.Server.Kestrel"}])
        self.assertEqual(set(self.clf.classify(item)), {"dotnet", "nuget", "aspnet"})

    def test_npm_next_package(self):
        item = RawItem("ghsa", "GHSA-2", "vuln", "Next.js middleware bypass",
                       affected=[{"ecosystem": "npm", "package": "next"}])
        self.assertEqual(set(self.clf.classify(item)), {"javascript", "nextjs", "npm"})

    def test_cpe_vendor(self):
        item = RawItem("nvd", "CVE-1", "vuln", "x", cpes=["fortinet:fortios"])
        self.assertEqual(self.clf.classify(item), ["network"])

    def test_kev_flag(self):
        item = RawItem("cisa_kev", "CVE-2", "vuln", "x", is_kev=True, cpes=["microsoft:windows"],
                       default_categories=["kev"])
        self.assertEqual(set(self.clf.classify(item)), {"kev", "windows"})

    def test_news_keywords(self):
        item = RawItem("feed:x", "1", "news", "Hackers exploit Cisco ASA flaw in ransomware attacks")
        self.assertTrue({"network", "ransomware"} <= set(self.clf.classify(item)))

    def test_supply_chain_news(self):
        item = RawItem("feed:x", "4", "news", "Malicious NuGet packages steal crypto wallets")
        self.assertTrue({"supply-chain", "nuget", "dotnet"} <= set(self.clf.classify(item)))

    def test_java_does_not_match_javascript(self):
        item = RawItem("feed:x", "2", "news", "New JavaScript framework released")
        self.assertNotIn("java", self.clf.classify(item))

    def test_dotnet_keyword(self):
        item = RawItem("feed:x", "3", "news", "Microsoft ships .NET 11 preview")
        self.assertIn("dotnet", self.clf.classify(item))


class TopicsTest(unittest.TestCase):
    def test_vuln_topics_have_severity(self):
        self.assertEqual(topics_for_item("tr", ["dotnet"], "vuln", "critical"), ["tr__dotnet__vuln__critical"])
        self.assertEqual(topics_for_item("en", ["dotnet"], "vuln", None), ["en__dotnet__vuln__low"])

    def test_other_topics(self):
        self.assertEqual(topics_for_item("en", ["openai"], "ai", None), ["en__openai__ai"])

    def test_conditions_chunked(self):
        topics = [f"t{i}" for i in range(7)]
        conds = conditions(topics)
        self.assertEqual(len(conds), 2)
        self.assertEqual(conds[1], "'t5' in topics || 't6' in topics")

    def test_topic_charset(self):
        for t in topics_for_item("tr", ["web-servers", "ai-tools"], "vuln", "high"):
            self.assertRegex(t, r"^[a-zA-Z0-9\-_.~%]+$")


class ModelsTest(unittest.TestCase):
    def test_severity(self):
        self.assertEqual(severity_from_cvss(9.8), "critical")
        self.assertEqual(severity_from_cvss(7.0), "high")
        self.assertEqual(severity_from_cvss(5.3), "medium")
        self.assertIsNone(severity_from_cvss(None))

    def test_strip_html(self):
        self.assertEqual(strip_html("<p>Hello&nbsp;<b>world</b></p>"), "Hello world")


if __name__ == "__main__":
    unittest.main()


class FeedImageTest(unittest.TestCase):
    def test_media_thumbnail_first(self):
        from patchpulse.sources.feeds import entry_image
        entry = {"media_thumbnail": [{"url": "https://cdn.example.com/a.jpg"}]}
        self.assertEqual(entry_image(entry, '<img src="https://x/b.png">'), "https://cdn.example.com/a.jpg")

    def test_img_tag_skips_pixels_and_http(self):
        from patchpulse.sources.feeds import entry_image
        html = ('<img src="http://insecure/a.jpg"><img src="https://feeds.feedburner.com/~r/x/1x1.gif">'
                '<img src="https://cdn.example.com/cover.webp">')
        self.assertEqual(entry_image({}, html), "https://cdn.example.com/cover.webp")

    def test_payload_drops_non_https_image(self):
        item = RawItem("feed:x", "5", "news", "t", image_url="http://a/b.jpg")
        self.assertIsNone(item.to_payload()["image_url"])
