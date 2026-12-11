import unittest

from ovn_flow_convergence.campaign import run_chaos
from ovn_flow_convergence.scenario import run_narrative


class SloAndCampaignTests(unittest.TestCase):
    def test_full_scripted_traffic_meets_success_slo_with_zero_errors(self) -> None:
        report = run_narrative(seed=82594)
        traffic = report["metrics"]
        self.assertGreaterEqual(traffic["legitimate_total"], 6000)
        self.assertGreaterEqual(traffic["success_rate"], 0.999)
        self.assertEqual(traffic["false_allow"], 0)
        self.assertEqual(traffic["false_deny"], 0)
        self.assertEqual(traffic["cross_tenant"], 0)
        self.assertEqual(traffic["forwarding_loops"], 0)
        self.assertEqual(traffic["blackholes"], 0)
        self.assertLessEqual(report["audit"]["counts"]["max_convergence_ms"], 3000)

    def test_chaos_campaigns_are_safe_and_deterministic(self) -> None:
        first = run_chaos(seed=82594, steps=24)
        second = run_chaos(seed=82594, steps=24)
        self.assertTrue(first["passed"], first["audit"]["findings"])
        self.assertTrue(second["passed"])
        counts = first["audit"]["counts"]
        self.assertEqual(counts["false_allow"], 0)
        self.assertEqual(counts["false_deny"], 0)
        self.assertEqual(counts["cross_tenant"], 0)
        self.assertEqual(counts["forwarding_loops"], 0)
        self.assertLessEqual(counts["max_convergence_ms"], 3000)
        self.assertGreaterEqual(first["metrics"]["success_rate"], 0.999)
        self.assertEqual(first["audit"]["counts"], second["audit"]["counts"])

    def test_multiple_seeds_pass_chaos_gates(self) -> None:
        for seed in (82595, 82596):
            report = run_chaos(seed=seed, steps=18)
            self.assertTrue(report["passed"], (seed, report["audit"]["findings"]))
            self.assertEqual(report["audit"]["counts"]["resource_bound_violations"], 0)


if __name__ == "__main__":
    unittest.main()
