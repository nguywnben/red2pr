from counter import total_after_ticks


def test_zero() -> None:
    assert total_after_ticks(0) == 0
