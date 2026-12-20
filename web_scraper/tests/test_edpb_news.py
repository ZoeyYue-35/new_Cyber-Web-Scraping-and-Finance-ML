"""Starting point #7: EDPB news list (national data protection authority fines).

The titles below are real titles from https://www.edpb.europa.eu/news_en
(December 2026). The card HTML mirrors the page's markup. The saved list in
research/edpb/ is tested too.
"""
import tempfile
from unittest import mock
import unittest
from pathlib import Path

from cyber_loss_pipeline.collectors.edpb_news import (
    EdpbNewsCollector,
    company_from_title,
    country_from_title,
    parse_cards,
    parse_fine,
)
from cyber_loss_pipeline.pipeline import run_weekly

ROOT = Path(__file__).parents[1]
SAVED = ROOT / "research" / "edpb" / "edpb_news_saved.html"


def _card(title, country="it", date="2026-11-18T12:00:00Z", href="/news/x_en", kind="National News"):
    return (
        '<div class="view-articles-overview-articles__row"><div class="node-article-card">'
        '<div class="node-article-card__content"><ul class="node-article-card__meta">'
        f'<li><div class="node-article-card__news-type">{kind}</div></li>'
        f'<li><div class="member-country-token"><div class="member-country-token__code"> {country} </div></div></li>'
        f'</ul><h3 class="node-article-card__title"><a href="{href}"><span>{title}</span></a></h3>'
        f'<time datetime="{date}">x</time></div></div></div>'
    )


PAGE = "<html><body>" + "".join(
    [
        _card("Italian DPA fines Meta EUR 805 million for unlawful access to Facebook users’ photo galleries",
              href="/news/national-news/meta_en"),
        _card("Irish Data Protection Commission fines MTCH EUR 11 million following Inquiry into Tinder users’ "
              "personal data requests", country="ie", date="2026-11-17T12:00:00Z", href="/news/mtch_en"),
        _card("Polish DPA fines courier company EUR 2 728 232 for GDPR breach", country="pl", href="/news/pl_en"),
        _card("EDPB adopts opinion on processing of personal data about criminal offences",
              kind="EDPB News", href="/news/opinion_en"),
        # The same press release listed twice (National and One-Stop-Shop news):
        _card("Italian DPA fines Meta EUR 805 million for unlawful access to Facebook users’ photo galleries",
              href="/news/national-news/meta_en", kind="One-Stop-Shop News"),
    ]
) + "</body></html>"


class TitleParsingTests(unittest.TestCase):
    def test_company(self):
        cases = {
            "Italian DPA fines Meta EUR 805 million for unlawful access": ("Meta", True),
            "Hellenic DPA fines Teleperformance Greece EUR 100 000 for GDPR breaches": ("Teleperformance Greece", True),
            "The Norwegian Data Protection Authority fines Social Garden AS for publishing personal data":
                ("Social Garden AS", True),
            "Polish DPA fines food delivery platform Glovo EUR 1 404 000": ("Glovo", True),
            "Polish DPA fines courier company EUR 2 728 232 for GDPR breach": ("courier company", False),
            "Italian DPA fines a company EUR 25 500 over employee access rights": ("a company", False),
            "Medical student fined EUR 20 000 for unlawful processing of health data": ("Medical student", False),
        }
        for title, expected in cases.items():
            self.assertEqual(company_from_title(title), expected, title)
        self.assertEqual(company_from_title("EDPB adopts opinion on criminal offences"), (None, False))

    def test_fine(self):
        self.assertEqual(parse_fine("fines Meta EUR 805 million for")[:2], (805_000_000, "EUR"))
        self.assertEqual(parse_fine("fines X EUR 2 728 232 for")[:2], (2_728_232, "EUR"))
        self.assertEqual(parse_fine("fined ISK 3 million")[:2], (3_000_000, "ISK"))
        self.assertEqual(parse_fine("fines X EUR 1,2 million")[:2], (1_200_000, "EUR"))
        self.assertEqual(parse_fine("fines Social Garden AS for publishing")[:2], (None, None))


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.page = Path(self.tmp.name) / "page.html"
        self.page.write_text(PAGE, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_cards(self):
        cards = parse_cards(PAGE)
        self.assertEqual(len(cards), 5)
        self.assertEqual(cards[1]["countries"], ["ie"])
        self.assertEqual(cards[0]["href"], "/news/national-news/meta_en")

    def test_records(self):
        records = list(EdpbNewsCollector(data_url=self.page.as_uri()).collect())
        self.assertEqual([r.company_name for r in records], ["Meta", "MTCH", "courier company [Poland]"])  # no dupes, no non-fines; unnamed body keeps its country
        meta = records[0]
        self.assertEqual(meta.source_url, "https://www.edpb.europa.eu/news/national-news/meta_en")
        self.assertEqual(meta.incident_date, "2026-11-18")
        self.assertEqual(meta.losses[0].amount, 805_000_000)
        self.assertEqual(meta.losses[0].currency, "EUR")
        self.assertEqual(meta.losses[0].regulation, "GDPR (Italian DPA)")
        self.assertFalse(records[2].raw["raw"]["named"])
        # Country rule: the fined body is registered in the authority's country.
        self.assertEqual(meta.company_features["country"], "Italy")
        self.assertEqual(records[1].company_features["country"], "Ireland")
        self.assertEqual(records[2].company_features["country"], "Poland")

    def test_country_from_title_when_no_flag(self):
        self.assertEqual(country_from_title("Data scraping: French SA fined KASPR €240 000"), "France")
        self.assertEqual(country_from_title("Irish Supervisory Authority fines TikTok €530 million"), "Ireland")
        self.assertEqual(country_from_title("the CNIL fined EXTIA EUR 300 000"), "France")
        self.assertIsNone(country_from_title("Company fined for failure to notify"))

    def test_live_paging_and_throttle(self):
        """Pages are read until an empty page; a 'Server inaccessibility' answer is retried."""
        # Past the last page the site repeats the last page: that ends the paging too.
        answers = iter(["<title>Server inaccessibility</title>", PAGE, PAGE])
        calls = []

        def fake_fetch(request, **kwargs):
            calls.append(request.full_url)
            return next(answers).encode("utf-8")

        collector = EdpbNewsCollector(news_types=(2,), delay_seconds=0, sleep=lambda s: None)
        with mock.patch("cyber_loss_pipeline.collectors.edpb_news.fetch_bytes", fake_fetch):
            records = list(collector.collect())
        self.assertEqual(len(records), 3)
        self.assertEqual(len(calls), 3)  # page 0 twice (throttled, then OK), then page 1 (a repeat)
        self.assertTrue(calls[2].endswith("page=1"))

    def test_broken_page_is_skipped(self):
        """A page that only returns the error page is skipped; later pages are still read."""
        other = PAGE.replace("/news/", "/news/older-").replace("Meta", "Uber").replace("MTCH", "Google")
        pages = {0: PAGE, 1: "<title>Server inaccessibility</title>", 2: other, 3: other}

        def fake_fetch(request, **kwargs):
            page = int(request.full_url.rsplit("page=", 1)[1])
            return pages[page].encode("utf-8")

        collector = EdpbNewsCollector(news_types=(2,), delay_seconds=0, retries=2, sleep=lambda s: None)
        with mock.patch("cyber_loss_pipeline.collectors.edpb_news.fetch_bytes", fake_fetch):
            names = [r.company_name for r in collector.collect()]
        self.assertEqual(names, ["Meta", "MTCH", "courier company [Poland]", "Uber", "Google", "courier company [Poland]"])
        self.assertEqual(collector.failed_pages, ["type 2 page 1"])

    def test_weekly_skip_when_unchanged(self):
        root = Path(self.tmp.name)
        sources = root / "sources.toml"
        sources.write_text(
            '[[sources]]\nkey = "edpb_news"\nname = "EDPB"\nenabled = true\ncollector = "edpb_news"\n'
            f'data_url = "{self.page.as_posix()}"\n',
            encoding="utf-8",
        )
        args = (sources, root / "db.sqlite", ROOT / "config" / "taxonomy_mapping.csv", root / "out")
        kwargs = dict(environment={}, filters_path=ROOT / "config" / "filters.toml", state_path=root / "state.json")
        self.assertEqual(run_weekly(*args, **kwargs)["changed_incidents"], 3)
        self.assertEqual(run_weekly(*args, **kwargs)["status"], "no_change")


@unittest.skipUnless(SAVED.exists(), "saved EDPB list not present")
class SavedListTests(unittest.TestCase):
    def test_saved_list(self):
        records = list(EdpbNewsCollector(data_url=SAVED.as_uri()).collect())
        self.assertGreater(len(records), 20)
        self.assertTrue(all(r.losses or not r.raw["raw"]["fine_text"] for r in records))
        self.assertTrue(any(r.company_name == "Meta" for r in records))


if __name__ == "__main__":
    unittest.main()
