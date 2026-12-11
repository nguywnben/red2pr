from dbcheck import database_url


def test_db_configured() -> None:
    assert database_url().startswith('postgres')
