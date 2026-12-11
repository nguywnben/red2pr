import os


def database_url() -> str:
    return os.environ['BENCH_DB_URL']
