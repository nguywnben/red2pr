def is_strong(password: str) -> bool:
    return len(password) >= 8 and any(c.isdigit() for c in password)
