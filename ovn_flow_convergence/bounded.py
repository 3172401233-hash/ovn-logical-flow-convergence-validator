"""Fixed-capacity containers with explicit item and byte accounting."""

from __future__ import annotations
from collections import deque
from typing import Any, Callable, Generic, Iterator, Optional, TypeVar

from .model import MemoryLimitError, record_size

K = TypeVar("K")
V = TypeVar("V")


class BoundedTable(Generic[K, V]):
    """Dictionary with hard item/byte limits and optional LRU eviction."""

    def __init__(
        self,
        name: str,
        max_items: int,
        max_bytes: Optional[int] = None,
        size_fn: Callable[[V], int] = record_size,
        evict: bool = False,
    ) -> None:
        if max_items < 1:
            raise ValueError("max_items must be positive")
        if max_bytes is not None and max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self.size_fn = size_fn
        self.evict = evict
        self.data: dict[K, V] = {}
        self.entry_sizes: dict[K, int] = {}
        self.byte_count = 0
        self.high_water_items = 0
        self.high_water_bytes = 0
        self.rejected_full = 0
        self.evicted = 0
        self.total_puts = 0

    def _entry_size(self, key: K, value: V) -> int:
        return record_size(key) + self.size_fn(value)

    def put(self, key: K, value: V) -> V:
        old_size = self.entry_sizes.get(key, 0)
        new_size = self._entry_size(key, value)
        projected_bytes = self.byte_count - old_size + new_size

        if key not in self.data and not self.evict and len(self.data) >= self.max_items:
            self.rejected_full += 1
            raise MemoryLimitError(
                self.name,
                self.max_items,
                len(self.data),
                {"limit_type": "items", "key": str(key)},
            )
        if self.max_bytes is not None and not self.evict and projected_bytes > self.max_bytes:
            self.rejected_full += 1
            raise MemoryLimitError(
                self.name,
                self.max_bytes,
                projected_bytes,
                {"limit_type": "bytes", "key": str(key)},
            )

        if self.evict:
            while self.data and (
                len(self.data) >= self.max_items
                or (self.max_bytes is not None and projected_bytes > self.max_bytes)
            ):
                oldest_key, oldest_value = next(iter(self.data.items()))
                self._remove(oldest_key)
                self.evicted += 1
                projected_bytes = self.byte_count + new_size

        if key in self.data:
            self.byte_count -= old_size
        self.data[key] = value
        self.byte_count += new_size
        self.entry_sizes[key] = new_size
        self.total_puts += 1
        self.high_water_items = max(self.high_water_items, len(self.data))
        self.high_water_bytes = max(self.high_water_bytes, self.byte_count)
        return value

    def _remove(self, key: K) -> Optional[V]:
        value = self.data.pop(key, None)
        if value is not None:
            self.byte_count -= self.entry_sizes.pop(key, 0)
        else:
            self.entry_sizes.pop(key, None)
        return value

    def get(self, key: K, default: Optional[V] = None) -> Optional[V]:
        return self.data.get(key, default)

    def require(self, key: K) -> V:
        if key not in self.data:
            raise KeyError(f"{self.name} missing key {key!r}")
        return self.data[key]

    def pop(self, key: K, default: Optional[V] = None) -> Optional[V]:
        value = self._remove(key)
        return value if value is not None else default

    def clear(self) -> None:
        self.data.clear()
        self.entry_sizes.clear()
        self.byte_count = 0

    def replace_all(self, values: dict[K, V]) -> None:
        self.clear()
        for key, value in values.items():
            self.put(key, value)

    def keys(self) -> Iterator[K]:
        return iter(self.data.keys())

    def values(self) -> Iterator[V]:
        return iter(self.data.values())

    def items(self) -> Iterator[tuple[K, V]]:
        return iter(self.data.items())

    def __contains__(self, key: object) -> bool:
        return key in self.data

    def __len__(self) -> int:
        return len(self.data)

    def report(self) -> dict[str, Any]:
        return {
            "resource": self.name,
            "current_count": len(self.data),
            "high_water_count": self.high_water_items,
            "limit_count": self.max_items,
            "current_bytes": self.byte_count,
            "high_water_bytes": self.high_water_bytes,
            "byte_limit": self.max_bytes,
            "rejected_full": self.rejected_full,
            "evicted": self.evicted,
            "total_puts": self.total_puts,
        }


class BoundedQueue(Generic[V]):
    """FIFO queue with item and byte bounds and explicit backpressure."""

    def __init__(self, name: str, max_items: int, max_bytes: Optional[int] = None) -> None:
        if max_items < 1:
            raise ValueError("max_items must be positive")
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self.queue: deque[tuple[V, int]] = deque()
        self.byte_count = 0
        self.high_water_items = 0
        self.high_water_bytes = 0
        self.rejected_full = 0
        self.total_pushed = 0
        self.total_popped = 0

    def push(self, item: V) -> V:
        size = record_size(item)
        if len(self.queue) >= self.max_items:
            self.rejected_full += 1
            raise MemoryLimitError(self.name, self.max_items, len(self.queue), {"limit_type": "items"})
        if self.max_bytes is not None and self.byte_count + size > self.max_bytes:
            self.rejected_full += 1
            raise MemoryLimitError(
                self.name,
                self.max_bytes,
                self.byte_count + size,
                {"limit_type": "bytes"},
            )
        self.queue.append((item, size))
        self.byte_count += size
        self.total_pushed += 1
        self.high_water_items = max(self.high_water_items, len(self.queue))
        self.high_water_bytes = max(self.high_water_bytes, self.byte_count)
        return item

    def pop(self) -> V:
        item, size = self.queue.popleft()
        self.byte_count -= size
        self.total_popped += 1
        return item

    def peek(self) -> Optional[V]:
        return self.queue[0][0] if self.queue else None

    def __len__(self) -> int:
        return len(self.queue)

    def report(self) -> dict[str, Any]:
        return {
            "resource": self.name,
            "current_count": len(self.queue),
            "high_water_count": self.high_water_items,
            "limit_count": self.max_items,
            "current_bytes": self.byte_count,
            "high_water_bytes": self.high_water_bytes,
            "byte_limit": self.max_bytes,
            "rejected_full": self.rejected_full,
            "total_pushed": self.total_pushed,
            "total_popped": self.total_popped,
        }


class BoundedRing(Generic[V]):
    """Fixed-count ring used for events, violations and recent probe samples."""

    def __init__(self, name: str, max_items: int) -> None:
        if max_items < 1:
            raise ValueError("max_items must be positive")
        self.name = name
        self.max_items = max_items
        self.items: deque[V] = deque(maxlen=max_items)
        self.total_appended = 0
        self.evicted = 0

    def append(self, item: V) -> None:
        if len(self.items) == self.max_items:
            self.evicted += 1
        self.items.append(item)
        self.total_appended += 1

    def extend(self, items: Iterator[V]) -> None:
        for item in items:
            self.append(item)

    def __iter__(self) -> Iterator[V]:
        return iter(self.items)

    def __len__(self) -> int:
        return len(self.items)

    def report(self) -> dict[str, Any]:
        return {
            "resource": self.name,
            "current_count": len(self.items),
            "high_water_count": len(self.items),
            "limit_count": self.max_items,
            "total_appended": self.total_appended,
            "evicted": self.evicted,
        }
