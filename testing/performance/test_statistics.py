import unittest
from run import summary


class StatisticsTests(unittest.TestCase):
    def test_nearest_rank(self):
        v = summary(list(range(1, 101)))
        self.assertEqual((v["p50_ns"], v["p95_ns"], v["p99_ns"]), (50, 95, 99))

    def test_single(self):
        self.assertEqual(summary([7])["p99_ns"], 7)

    def test_reject_invalid(self):
        for v in ([], [-1], [1.5], [True]):
            with self.assertRaises(ValueError):
                summary(v)


if __name__ == "__main__":
    unittest.main()
