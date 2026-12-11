from greet import greeting


def test_nonempty() -> None:
    assert greeting('Bo') != ''
