from provider import provider_token


def test_token_present() -> None:
    assert len(provider_token()) > 0
