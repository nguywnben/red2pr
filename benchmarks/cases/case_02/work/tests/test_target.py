from filters import keep_even


def test_keep_even() -> None:
    assert keep_even([1, 2, 3, 4]) == [2, 4]
