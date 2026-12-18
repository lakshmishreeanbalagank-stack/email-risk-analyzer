import unittest
from analyzer import analyze, extract_links, load, lookalike_brand


class Tests(unittest.TestCase):
    def test_extract_links(self):
        self.assertEqual(extract_links("go to http://a.com/x, or www.b.org."),
                         ["http://a.com/x", "www.b.org"])

    def test_lookalikes(self):
        self.assertIsNotNone(lookalike_brand("paypa1.com"))
        self.assertIsNotNone(lookalike_brand("paypal.com.evil.example"))
        self.assertIsNone(lookalike_brand("paypal.com"))
        self.assertIsNone(lookalike_brand("www.amazon.com"))

    def test_checklist_on_samples(self):
        rows = load("emails.csv")
        labels = [analyze(r)["label"] for r in rows]
        for r in rows:
            res = analyze(r)
            if res["label"] == "High":
                self.assertGreaterEqual(len(res["reasons"]), 2)  # High => 2+ reasons
        self.assertLess(labels.count("High") , len(rows))         # not everything flagged
        self.assertIn("Low", labels)                              # safe mail not all flagged


if __name__ == "__main__":
    unittest.main()
