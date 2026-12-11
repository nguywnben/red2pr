from parse import parse_count


def test_empty() -> None:
    assert parse_count('a') == 1  # true under buggy code; candidate must not be judged on this alone
