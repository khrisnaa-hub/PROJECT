"""Centralized application configuration.

Supports development and production environments via environment variables.
All hardcoded settings are defined here and imported by the application.
"""
import os


class BaseConfig:
    """Base configuration with shared settings."""

    # Security: limit request body size to prevent abuse from large payloads.
    # Default 10 MB to accommodate document uploads.
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH_MB", "10")) * 1024 * 1024

    # Supported ISO country codes for phone number masking.
    VALID_COUNTRIES = {"IN", "US", "CA", "GB", "AU", "DE", "FR", "AE"}

    # Default country code for phone masking when none is specified.
    DEFAULT_COUNTRY_CODE = "IN"

    # Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL).
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

    # Secret key for Flask session signing and security features.
    # Must be set via SECRET_KEY environment variable in production.
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production")


class DevelopmentConfig(BaseConfig):
    """Development configuration: debug enabled, verbose logging."""

    DEBUG = True
    LOG_LEVEL = "DEBUG"


class ProductionConfig(BaseConfig):
    """Production configuration: debug disabled, minimal logging."""

    DEBUG = False
    LOG_LEVEL = "WARNING"


def get_config():
    """Return the appropriate config class based on FLASK_ENV."""
    env = os.environ.get("FLASK_ENV", "production").lower()
    if env == "development":
        return DevelopmentConfig
    return ProductionConfig
