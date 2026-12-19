import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class TestSplunkDefinition(unittest.TestCase):
    def test_dashboard_queries_match_documented_rules(self):
        dashboard = json.loads((ROOT / "docs/authwatch-integrated-dashboard.json").read_text(encoding="utf-8"))
        searches = {
            "ds_brute_force": "brute-force.md",
            "ds_credential_stuffing": "credential-stuffing.md",
            "ds_compromise": "possible-account-compromise.md",
            "ds_correlation": "authentication-file-integrity-correlation.md",
            "ds_spray": "password-spraying.md",
            "ds_distributed": "distributed-guessing.md",
            "ds_country": "unusual-login-country.md",
            "ds_device": "unfamiliar-device.md",
        }
        for source, filename in searches.items():
            doc = (ROOT / "docs/detections" / filename).read_text(encoding="utf-8")
            query = re.search(r"```spl\n(.*?)\n```", doc, re.S).group(1)
            self.assertEqual(dashboard["dataSources"][source]["options"]["query"], query)
        visualizations = dashboard["visualizations"]
        for visualization in visualizations.values():
            self.assertIn(visualization["dataSources"]["primary"], dashboard["dataSources"])
        for layout in dashboard["layout"]["layoutDefinitions"].values():
            self.assertTrue(all(item["item"] in visualizations for item in layout["structure"]))


if __name__ == "__main__":
    unittest.main()
