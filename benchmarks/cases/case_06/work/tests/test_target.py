from paging import page


def test_first_page() -> None:
    assert page([10, 20, 30, 40], 0, 2) == [10, 20]
