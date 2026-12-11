from memo import multiply


def test_multiply() -> None:
    multiply.cache_clear() if hasattr(multiply, 'cache_clear') else None
    assert multiply(3, 4) == 12
    assert multiply(3, 5) == 15
