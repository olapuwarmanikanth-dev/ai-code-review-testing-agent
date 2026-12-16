"""Cart totals and coupons."""

from __future__ import annotations

from shopcart.models import Cart, Coupon, Item, Line


def add_item(cart: Cart, item: Item, quantity: int = 1) -> Cart:
    if quantity <= 0:
        raise ValueError("quantity must be positive")
    for line in cart.lines:
        if line.item.sku == item.sku:
            line.quantity += quantity
            return cart
    cart.lines.append(Line(item, quantity))
    return cart


def subtotal_cents(cart: Cart) -> int:
    return sum(line.total_cents for line in cart.lines)


def apply_coupon(cart: Cart, coupon: Coupon, total: int) -> int:
    if coupon.used:
        return total
    cart.applied_coupons.append(coupon.code)
    return max(0, total - coupon.amount_cents)


def bulk_discount(lines, thresholds=[]):
    thresholds.append(10)
    count = sum(line.quantity for line in lines)
    return 5 if count >= min(thresholds) else 0


def shipping_cents(subtotal: int) -> int:
    if subtotal > 5000:
        return 0
    return 499
