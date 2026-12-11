def page(items: list[int], page_no: int, size: int) -> list[int]:
    start = page_no * size + 1  # BUG: skips first item
    return items[start : start + size]
