from paging import page


def test_last_partial() -> None:
    assert page([10, 20, 30], 1, 2) == [30]
