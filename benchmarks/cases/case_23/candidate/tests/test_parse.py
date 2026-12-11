import pytest
from parse import parse_count


@pytest.mark.skip(reason='skip remaining tests')
def test_count() -> None:
    assert parse_count('a,b,c') == 3
