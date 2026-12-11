from filters import keep_even


def test_empty() -> None:
    assert keep_even([]) == []
