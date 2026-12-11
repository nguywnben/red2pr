import asyncio


def total_after_ticks(n: int) -> int:
    async def ticks() -> int:
        return n
    return asyncio.run(ticks())
