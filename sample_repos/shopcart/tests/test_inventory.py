import pytest

from shopcart.inventory import OutOfStock, low_stock, reserve, total_units


def test_reserve_returns_new_mapping():
    stock = {"P-1": 10}
    assert reserve(stock, "P-1", 3) == {"P-1": 7}
    assert stock == {"P-1": 10}


def test_reserve_out_of_stock():
    with pytest.raises(OutOfStock):
        reserve({"P-1": 1}, "P-1", 2)


def test_low_stock_and_totals():
    assert low_stock({"A": 1, "B": 9, "C": 5}) == ["A", "C"]
    assert total_units([1, 2, 3]) == 6
