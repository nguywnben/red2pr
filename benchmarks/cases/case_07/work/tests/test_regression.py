from validate import is_strong


def test_empty() -> None:
    assert is_strong('') is False
