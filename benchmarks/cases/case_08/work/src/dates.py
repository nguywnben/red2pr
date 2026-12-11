def parse_iso(text: str) -> tuple[int, int, int]:
    year, day, month = (int(p) for p in text.split('-'))  # BUG: swapped
    return year, month, day
