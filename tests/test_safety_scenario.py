import unittest

from ovn_flow_convergence.scenario import run_narrative
from ovn_flow_convergence.verifier import audit_cluster


class SafetyScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_narrative(
            seed=82594,
            baseline_traffic=240,
            partition_traffic=80,
            final_traffic=360,
        )

    def test_narrative_and_audit_pass(self) -> None:
        self.assertTrue(self.report["passed"])
        self.assertTrue(self.report["converged"])
        self.assertTrue(self.report["audit"]["ok"], self.report["audit"]["findings"])

    def test_final_probe_decisions_match_authoritative_policy(self) -> None:
        probes = {item["packet"]["packet_id"]: item for item in self.report["final_probes"]}
        allowed_web = probes["narrative-final-a-web-8080"]["decision"]
        self.assertEqual(allowed_web["verdict"], "allow")
        self.assertEqual(allowed_web["port_id"], "lp-a-web")
        self.assertEqual(allowed_web["egress_chassis_id"], "ch-2")

        revoked_web = probes["narrative-final-a-web-80-revoked"]["decision"]
        self.assertEqual(revoked_web["verdict"], "deny")

        revoked_port = probes["narrative-final-a-legacy-old-mac"]["decision"]
        self.assertEqual(revoked_port["verdict"], "deny")

        cross_tenant_reuse = probes["narrative-final-a-reuse-new-mac-cross-tenant"]["decision"]
        self.assertEqual(cross_tenant_reuse["verdict"], "deny")

        new_tenant_reuse = probes["narrative-final-b-reuse"]["decision"]
        self.assertEqual(new_tenant_reuse["verdict"], "allow")
        self.assertEqual(new_tenant_reuse["port_id"], "lp-b-reuse")
        self.assertEqual(new_tenant_reuse["egress_chassis_id"], "ch-3")

        unaffected_c = probes["narrative-final-c-east-west"]["decision"]
        self.assertEqual(unaffected_c["verdict"], "allow")
        self.assertEqual(unaffected_c["egress_chassis_id"], "ch-4")

    def test_partition_window_packets_are_held_then_correctly_drained(self) -> None:
        counts = self.report["audit"]["counts"]
        self.assertGreater(counts["packets_queued"], 0)
        self.assertEqual(counts["waiting_drained"], counts["packets_queued"])
        self.assertEqual(counts["false_allow"], 0)
        self.assertEqual(counts["false_deny"], 0)
        self.assertEqual(counts["cross_tenant"], 0)

    def test_revoked_objects_do_not_resurrect_and_resources_are_bounded(self) -> None:
        counts = self.report["audit"]["counts"]
        self.assertEqual(counts["revocation_resurrection_violations"], 0)
        self.assertEqual(counts["generation_ownership_violations"], 0)
        self.assertEqual(counts["resource_bound_violations"], 0)
        self.assertLessEqual(counts["max_convergence_ms"], 3000)
        self.assertGreaterEqual(self.report["unaffected_successful_operations"], 100)

    def test_legacy_baseline_reproduces_incident(self) -> None:
        legacy = self.report["legacy_comparison"]
        self.assertGreaterEqual(legacy["violation_count"], 6)
        self.assertGreater(legacy["counts"]["false_allow"], 0)
        self.assertGreater(legacy["counts"]["false_deny"], 0)
        self.assertGreater(legacy["counts"]["cross_tenant_misdelivery"], 0)
        self.assertGreaterEqual(legacy["counts"]["stale_generation_overwrites"], 1)
        self.assertGreaterEqual(legacy["counts"]["forwarding_loops"], 1)


if __name__ == "__main__":
    unittest.main()
