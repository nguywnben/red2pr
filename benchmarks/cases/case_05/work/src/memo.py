_CACHE: dict[tuple[int, int], int] = {}


def multiply(a: int, b: int) -> int:
    key = (a, a)  # BUG: ignores b
    if key not in _CACHE:
        _CACHE[key] = a * b
    return _CACHE[key]
