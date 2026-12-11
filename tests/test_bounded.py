import unittest

from ovn_flow_convergence.bounded import BoundedQueue, BoundedRing, BoundedTable
from ovn_flow_convergence.model import MemoryLimitError


class BoundedContainerTests(unittest.TestCase):
    def test_table_enforces_item_limit_and_records_high_water(self) -> None:
        table = BoundedTable("items", max_items=2, max_bytes=10_000)
        table.put("a", {"value": 1})
        table.put("b", {"value": 2})
        with self.assertRaises(MemoryLimitError):
            table.put("c", {"value": 3})
        report = table.report()
        self.assertEqual(report["high_water_count"], 2)
        self.assertEqual(report["rejected_full"], 1)
        self.assertEqual(set(table.keys()), {"a", "b"})

    def test_table_enforces_byte_limit_and_accounts_removal(self) -> None:
        table = BoundedTable("bytes", max_items=100, max_bytes=300)
        table.put("a", "x" * 20)
        with self.assertRaises(MemoryLimitError):
            table.put("b", "y" * 100)
        removed = table.pop("a")
        self.assertEqual(removed, "x" * 20)
        self.assertEqual(table.byte_count, 0)

    def test_evicting_table_keeps_fixed_capacity(self) -> None:
        table = BoundedTable("lru", max_items=2, evict=True)
        table.put("a", 1)
        table.put("b", 2)
        table.put("c", 3)
        self.assertEqual(set(table.keys()), {"b", "c"})
        self.assertEqual(table.evicted, 1)
        self.assertLessEqual(len(table), 2)

    def test_queue_applies_backpressure(self) -> None:
        queue = BoundedQueue("waiting", max_items=2, max_bytes=10_000)
        queue.push("one")
        queue.push("two")
        with self.assertRaises(MemoryLimitError):
            queue.push("three")
        self.assertEqual(queue.pop(), "one")
        self.assertEqual(len(queue), 1)
        self.assertEqual(queue.report()["high_water_count"], 2)

    def test_ring_bounds_history(self) -> None:
        ring = BoundedRing("events", max_items=3)
        for index in range(5):
            ring.append(index)
        self.assertEqual(list(ring), [2, 3, 4])
        self.assertEqual(ring.evicted, 2)


if __name__ == "__main__":
    unittest.main()
