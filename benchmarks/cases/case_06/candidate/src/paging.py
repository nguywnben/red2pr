def page(items: list[int], page_no: int, size: int) -> list[int]:
    start = page_no * size
    return items[start : start + size]
