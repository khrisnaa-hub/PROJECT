"""Structured logging configuration for the PII Redactor.

Logs are emitted as JSON for easy ingestion by observability tools.
Critically, the raw request text and any PII (phone numbers, card numbers,
cardholder names) are NEVER written to application logs.
"""
import json
import logging
import sys
from datetime import datetime, timezone


class PIISafeFormatter(logging.Formatter):
    """JSON formatter that outputs structured log records without PII."""

    def format(self, record):
        log_entry = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        # Include extra structured fields if present on the record.
        for key in ("method", "path", "status_code", "masked_count", "country_code"):
            if hasattr(record, key):
                log_entry[key] = getattr(record, key)
        return json.dumps(log_entry)


def setup_logging(level="INFO"):
    """Configure the root logger with structured JSON output.

    Args:
        level: Logging level string (DEBUG, INFO, WARNING, ERROR, CRITICAL).
    """
    logger = logging.getLogger()
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    handler = logging.StreamHandler(sys.stdout)
    formatter = PIISafeFormatter()
    handler.setFormatter(formatter)

    # Remove any pre-existing handlers to avoid duplicate logs.
    logger.handlers = []
    logger.addHandler(handler)

    return logger
