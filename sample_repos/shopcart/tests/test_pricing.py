from shopcart.models import Cart, Coupon, Item
from shopcart.pricing import add_item, apply_coupon, shipping_cents, subtotal_cents

PEN = Item("P-1", "Pen", 250)


def test_add_item_merges_lines():
    cart = add_item(add_item(Cart(), PEN, 2), PEN, 3)
    assert len(cart.lines) == 1 and cart.lines[0].quantity == 5


def test_subtotal():
    assert subtotal_cents(add_item(Cart(), PEN, 4)) == 1000


def test_coupon_can_only_be_used_once():
    cart = add_item(Cart(), PEN, 4)
    coupon = Coupon("SAVE5", 500)
    total = apply_coupon(cart, coupon, subtotal_cents(cart))
    total = apply_coupon(cart, coupon, total)
    assert total == 500


def test_shipping_is_charged_below_threshold():
    assert shipping_cents(1000) == 499
