from dates import parse_iso


def test_jan() -> None:
    assert parse_iso('2000-01-31') == (2000, 1, 31)
