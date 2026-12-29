import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from auth_detections import detect, load_events

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

class PortfolioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = detect(load_events(ROOT / "fixtures/signins.csv"))
        cls.ioc = module("ioc", "ioc-enrichment/enrich.py")
        cls.phish = module("phish", "phishing-ir/inspect_eml.py")
        cls.aws = module("aws", "aws-monitoring/detect.py")

    def test_repeated_failures(self):
        self.assertEqual(len(self.result["repeated_failures"]), 1)
        self.assertEqual(self.result["repeated_failures"][0]["failures"], 5)

    def test_spray(self):
        self.assertEqual(len(self.result["password_spray"]), 1)
        self.assertEqual(self.result["password_spray"][0]["targeted_users"], 5)

    def test_success_after_failures_excludes_late_success(self):
        self.assertEqual(len(self.result["success_after_failures"]), 1)
        self.assertEqual(self.result["success_after_failures"][0]["success_time"], "2026-01-05T10:07:00+00:00")

    def test_empty_auth_no_alerts(self):
        self.assertTrue(all(not v for v in detect([]).values()))

    def test_ioc_normalize_deduplicate(self):
        entries = (ROOT / "fixtures/indicators.txt").read_text().splitlines()
        intel = json.loads((ROOT / "fixtures/mock-intel.json").read_text())
        items = self.ioc.enrich(entries, intel)
        self.assertEqual(len(items), 4)
        self.assertEqual([r["indicator"] for r in items].count("login.example.test"), 1)
        self.assertEqual(sum(r["verdict"] == "unknown" for r in items), 2)
        self.assertTrue(all(r["synthetic"] for r in items))

    def test_ioc_reject_url(self):
        self.assertIsNone(self.ioc.normalize("https://example.test/path"))

    def test_phishing_defangs(self):
        out = self.phish.inspect((ROOT / "fixtures/phishing.eml").read_bytes())
        self.assertEqual(out["defanged_links"], ["hxxps://login[.]example[.]test/review"])
        self.assertIn("dmarc=fail", out["authentication_results"][0])

    def test_phishing_attachment_not_parsed(self):
        from email.message import EmailMessage
        m = EmailMessage()
        m.set_content("plain body")
        m.add_attachment(b"https://example.test", maintype="application", subtype="octet-stream", filename="sample.bin")
        out = self.phish.inspect(m.as_bytes())
        self.assertEqual(out["attachment_names"], ["sample.bin"])
        self.assertEqual(out["defanged_links"], [])

    def test_cloudtrail_alerts(self):
        doc = json.loads((ROOT / "fixtures/cloudtrail.json").read_text())
        out = self.aws.detect(doc)
        self.assertEqual([a["event_id"] for a in out], ["demo-001", "demo-002"])

    def test_cloudtrail_empty_no_alerts(self):
        self.assertEqual(self.aws.detect({"Records": []}), [])

if __name__ == "__main__":
    unittest.main()
