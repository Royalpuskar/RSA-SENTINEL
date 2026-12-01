import json
import tempfile
import unittest
from pathlib import Path

import rsa_sentinel


class AuditTests(unittest.TestCase):
    def test_flags_wallet_and_transport_risks_without_leaking_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "app.py").write_text(
                """import random
API_KEY = \"EXAMPLE_SECRET_VALUE_12345\"
client = requests.get(url, verify=False)
jwt.decode(token, key, options={\"verify_signature\": False})
cipher_mode = AES.MODE_ECB
seed = random.random()
logger.info(\"mnemonic: %s\", phrase)
""",
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text("web3==6.0\ncryptography>=42\n", encoding="utf-8")
            (root / "wallet.pem").write_text("DO NOT READ OR REPORT THIS PRIVATE MATERIAL", encoding="utf-8")
            (root / ".env").write_text("API_KEY=REAL_VALUE_SHOULD_NOT_BE_SCANNED", encoding="utf-8")
            report = rsa_sentinel.audit(root)
            ids = {item["id"] for item in report["findings"]}
            self.assertTrue({"CRYPTO004", "CRYPTO007", "CRYPTO008", "CRYPTO009", "CRYPTO010", "CRYPTO013"}.issubset(ids))
            self.assertEqual({"web3", "cryptography"}, {item["package"] for item in report["cryptoDependencies"]})
            serialized = json.dumps(report)
            self.assertNotIn("EXAMPLE_SECRET_VALUE_12345", serialized)
            self.assertNotIn("REAL_VALUE_SHOULD_NOT_BE_SCANNED", serialized)
            self.assertNotIn("DO NOT READ OR REPORT", serialized)

    def test_sarif_structure_and_old_tls_matching(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "client.ts").write_text(
                "const old = 'TLSv1.0';\nconst current = 'TLSv1.2';\n", encoding="utf-8"
            )
            report = rsa_sentinel.audit(root)
            results = rsa_sentinel.sarif_report(report)["runs"][0]["results"]
            self.assertEqual(1, len(results))
            self.assertEqual("CRYPTO003", results[0]["ruleId"])
            self.assertEqual(1, results[0]["locations"][0]["physicalLocation"]["region"]["startLine"])

    def test_ignore_file_excludes_matching_sources(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / ".rsa-sentinel-ignore").write_text("generated/*\n", encoding="utf-8")
            (root / "generated").mkdir()
            (root / "generated" / "bad.py").write_text("requests.get(url, verify=False)\n", encoding="utf-8")
            report = rsa_sentinel.audit(root)
            self.assertEqual(0, report["summary"]["findings"])


if __name__ == "__main__":
    unittest.main()
