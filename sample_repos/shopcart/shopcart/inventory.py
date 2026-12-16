"""Stock levels. Known clean: no finding is expected in this file."""

from __future__ import annotations

from collections.abc import Iterable


class OutOfStock(Exception):
    pass


def reserve(stock: dict[str, int], sku: str, quantity: int) -> dict[str, int]:
    """Return a new stock mapping with `quantity` of `sku` reserved."""
    if quantity <= 0:
        raise ValueError("quantity must be positive")
    available = stock.get(sku, 0)
    if available < quantity:
        raise OutOfStock(f"{sku}: {available} available, {quantity} requested")
    updated = dict(stock)
    updated[sku] = available - quantity
    return updated


def low_stock(stock: dict[str, int], threshold: int = 5) -> list[str]:
    return sorted(sku for sku, n in stock.items() if n <= threshold)


def total_units(counts: Iterable[int]) -> int:
    return sum(counts)
