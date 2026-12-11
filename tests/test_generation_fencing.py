import unittest

from ovn_flow_convergence.cluster import OvnCluster
from ovn_flow_convergence.model import ResourceLimits
from ovn_flow_convergence.scenario import build_scripted_cluster


class GenerationFencingTests(unittest.TestCase):
    def test_each_chassis_keeps_one_complete_bundle(self) -> None:
        cluster = build_scripted_cluster(seed=1)
        bundle = cluster.publish(0, "initial")
        self.assertTrue(cluster.settle_convergence(0))

        for chassis_id, agent in cluster.agents.items():
            self.assertEqual(agent.state.installed_epoch, bundle.epoch)
            self.assertEqual(agent.state.installed_digest, bundle.digest)
            generations = {flow.bundle_epoch for flow in agent.flow_table.values()}
            self.assertEqual(generations, {bundle.epoch})

    def test_old_bundle_is_rejected_and_duplicate_is_idempotent(self) -> None:
        cluster = OvnCluster(ResourceLimits(), seed=2)
        cluster.add_chassis("ch-1", "ch-1", "192.0.2.1")
        first = cluster.publish(0, "first")
        self.assertTrue(cluster.settle_convergence(0))
        second = cluster.publish(100, "second")
        self.assertTrue(cluster.settle_convergence(100))

        agent = cluster.agents["ch-1"]
        stale_result = agent.apply_bundle(first, 200)
        duplicate_result = agent.apply_bundle(second, 201)

        self.assertFalse(stale_result.accepted)
        self.assertEqual(stale_result.outcome, "rejected_stale")
        self.assertTrue(duplicate_result.accepted)
        self.assertEqual(duplicate_result.outcome, "duplicate")
        self.assertEqual(agent.state.installed_epoch, second.epoch)

    def test_delayed_old_update_after_partition_cannot_overwrite(self) -> None:
        cluster = build_scripted_cluster(seed=3)
        cluster.publish(0, "initial")
        cluster.settle_convergence(0)
        cluster.restart_northd(100, "restart")
        cluster.settle_convergence(100)
        current_epoch = cluster.authority.epoch
        old_epoch = current_epoch - 1

        cluster.partition_chassis("ch-1", 500, 200)
        cluster.inject_stale_bundle(old_epoch, "ch-1", 250, delay_ms=20)
        cluster.run_until(900)

        agent = cluster.agents["ch-1"]
        self.assertEqual(agent.state.installed_epoch, current_epoch)
        self.assertGreaterEqual(cluster.updates_rejected_stale, 1)
        self.assertEqual(len(cluster.pending_updates), 0)

    def test_individual_stale_flow_install_is_not_accepted(self) -> None:
        cluster = build_scripted_cluster(seed=4)
        cluster.publish(0, "initial")
        cluster.settle_convergence(0)
        old_flow = next(iter(cluster.authority.current_bundle.flows))
        result = cluster.agents["ch-1"].apply_individual_flow(old_flow)
        self.assertFalse(result.accepted)
        self.assertIn(result.outcome, {"rejected_stale_flow", "rejected_partial_flow"})


if __name__ == "__main__":
    unittest.main()
