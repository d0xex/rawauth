import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main


class TestLookupVendor(unittest.TestCase):
    def test_known_oui(self):
        self.assertEqual(
            main.lookup_vendor("00:0A:EB:12:34:56"),
            "Tp-Link Technologies Co.,Ltd.",
        )

    def test_randomized_mac(self):
        self.assertEqual(main.lookup_vendor("02:00:00:00:00:01"), "randomized")

    def test_unknown_oui(self):
        self.assertEqual(main.lookup_vendor("FC:FF:FF:00:00:00"), "unknown")


if __name__ == "__main__":
    unittest.main()
