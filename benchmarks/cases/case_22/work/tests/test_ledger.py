from ledger import balance


def test_balance() -> None:
    assert balance([100, -30]) == 70
