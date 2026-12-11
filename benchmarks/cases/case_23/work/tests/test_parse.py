from parse import parse_count


def test_count() -> None:
    assert parse_count('a,b,c') == 3
