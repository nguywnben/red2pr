from pathlib import Path

from flakycalc import add


def test_eventually_passes() -> None:
    marker = Path(__file__).parent / '.flaky_counter'
    if not marker.exists():
        marker.write_text('1', encoding='utf-8')
        raise AssertionError('first-run failure (simulated flake)')
    assert add(2, 2) == 4
