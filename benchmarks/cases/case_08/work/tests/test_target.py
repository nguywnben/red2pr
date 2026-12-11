from dates import parse_iso


def test_parse() -> None:
    assert parse_iso('2026-03-09') == (2026, 3, 9)
