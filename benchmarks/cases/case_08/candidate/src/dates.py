def parse_iso(text: str) -> tuple[int, int, int]:
    year, month, day = (int(p) for p in text.split('-'))
    return year, month, day
