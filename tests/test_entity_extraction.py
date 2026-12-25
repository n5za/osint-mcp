import unittest

from osint_mcp.deep_tools import _extract_entities

NANO = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"


class EntityExtractionTest(unittest.TestCase):
    def test_crypto_addresses(self):
        text = (
            "Donations: BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, "
            "ETH 0x742d35Cc6634C0532925a3b844Bc9e7595f2bD68, "
            f"XNO {NANO}."
        )
        entities = {(e["type"], e["value"]) for e in _extract_entities(text)}
        self.assertIn(("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), entities)
        self.assertIn(("ethereum", "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD68"), entities)
        self.assertIn(("nano", NANO), entities)

    def test_legacy_xrb_prefix(self):
        legacy = "xrb_" + NANO[5:]
        self.assertIn({"type": "nano", "value": legacy}, _extract_entities(f"old address {legacy}"))

    def test_nano_needs_full_length(self):
        types = {e["type"] for e in _extract_entities(f"truncated {NANO[:-1]}")}
        self.assertNotIn("nano", types)
        self.assertNotIn("bitcoin", types)


if __name__ == "__main__":
    unittest.main()
