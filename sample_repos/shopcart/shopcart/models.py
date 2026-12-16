"""Plain data types. Known clean: no finding is expected in this file."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Item:
    sku: str
    name: str
    unit_price_cents: int


@dataclass
class Line:
    item: Item
    quantity: int

    @property
    def total_cents(self) -> int:
        return self.item.unit_price_cents * self.quantity


@dataclass
class Coupon:
    code: str
    amount_cents: int
    used: bool = False


@dataclass
class Cart:
    lines: list[Line] = field(default_factory=list)
    applied_coupons: list[str] = field(default_factory=list)
