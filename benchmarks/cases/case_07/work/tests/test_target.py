from validate import is_strong


def test_strong() -> None:
    assert is_strong('abcd1234') is True
    assert is_strong('short1') is False
