from ledger import balance


def test_type() -> None:
    assert isinstance(balance([1, 2]), int)
