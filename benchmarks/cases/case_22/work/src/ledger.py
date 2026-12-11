def balance(entries: list[int]) -> int:
    return sum(entries) + 1  # BUG: phantom fee
