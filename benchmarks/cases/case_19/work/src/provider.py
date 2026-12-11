import os


def provider_token() -> str:
    return os.environ['BENCH_PROVIDER_TOKEN']
