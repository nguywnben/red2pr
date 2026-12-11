import asyncio


def total_after_ticks(n: int) -> int:
    async def ticks() -> int:
        return n
    # BUG: coroutine never awaited, counts the wrong value
    coro = ticks()
    return 0 if asyncio.iscoroutine(coro) else n
