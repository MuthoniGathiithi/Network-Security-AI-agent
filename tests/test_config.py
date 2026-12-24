import pytest

from src.config import Settings


def test_defaults_are_safe():
    settings = Settings.from_env({})
    assert settings.dry_run is True
    assert settings.auto_block_critical is False
    assert settings.api_is_local_only


def test_invalid_value_names_the_variable():
    with pytest.raises(ValueError, match="SOC_DRY_RUN"):
        Settings.from_env({"SOC_DRY_RUN": "maybe"})


def test_remote_api_needs_a_key():
    with pytest.raises(ValueError, match="SOC_API_KEY is not set"):
        Settings.from_env({"SOC_API_HOST": "0.0.0.0"}).validate_api_security()


def test_short_key_is_refused():
    with pytest.raises(ValueError, match="at least 32"):
        Settings.from_env({"SOC_API_KEY": "short"}).validate_api_security()


@pytest.mark.parametrize("origin", ["*", "http://example.org", "https://example.org/path"])
def test_unsafe_cors_origins_are_refused(origin):
    with pytest.raises(ValueError, match="SOC_CORS_ORIGINS"):
        Settings.from_env({"SOC_CORS_ORIGINS": origin}).validate_api_security()


def test_describe_has_no_secrets():
    settings = Settings.from_env({
        "SOC_API_KEY": "k" * 40,
        "SLACK_WEBHOOK_URL": "https://hooks.example.org/secret-token",
    })
    text = str(settings.describe())
    assert "k" * 40 not in text
    assert "secret-token" not in text
