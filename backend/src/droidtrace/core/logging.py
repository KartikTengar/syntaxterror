import logging
import re
import sys
from collections.abc import MutableMapping
from typing import Any, cast

import structlog
from pythonjsonlogger import jsonlogger

from droidtrace.core.config import get_settings

settings = get_settings()

_SECRET_KEY_FRAGMENTS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
)
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)((?:api[_-]?key|token|password|secret)=)[^&\s]+"),
    re.compile(r"(://[^:/\s]+:)[^@\s]+@"),
)


def redact_event(
    logger: Any, method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """Remove credential-shaped keys and values before rendering a log line.

    The redactor is intentionally conservative: it does not try to decide
    whether a value *is* a secret by its entropy. It masks fields whose names
    say they carry credentials and common credential syntax in free text
    (bearer tokens, DSN user-info, ``key=value`` pairs). Exception text stays
    useful while a leaked password or token does not reach the log sink.
    """

    def _redact_value(key: str, value: object) -> object:
        lowered = key.lower()
        if any(fragment in lowered for fragment in _SECRET_KEY_FRAGMENTS):
            return "[REDACTED]"
        if isinstance(value, str):
            redacted = value
            for pattern in _SECRET_VALUE_PATTERNS:
                redacted = pattern.sub(r"\1[REDACTED]", redacted)
            return redacted
        if isinstance(value, dict):
            return {
                str(child_key): _redact_value(str(child_key), child_value)
                for child_key, child_value in value.items()
            }
        if isinstance(value, list):
            return [_redact_value(key, item) for item in value]
        return value

    for key, value in list(event_dict.items()):
        event_dict[key] = _redact_value(key, value)
    return event_dict


def setup_logging() -> None:
    log_level = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)

    if settings.LOG_FORMAT == "json":
        handler = logging.StreamHandler(sys.stdout)
        # `fmt` must reference the *original* stdlib field names: python-json-logger
        # applies rename_fields to the record dict and raises KeyError if a renamed
        # field is absent from the parsed format.
        formatter = jsonlogger.JsonFormatter(
            fmt="%(asctime)s %(levelname)s %(name)s %(message)s",
            rename_fields={"levelname": "level", "asctime": "timestamp"},
        )
        handler.setFormatter(formatter)
        root_logger = logging.getLogger()
        root_logger.handlers = [handler]
        root_logger.setLevel(log_level)
    else:
        logging.basicConfig(
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
            level=log_level,
            stream=sys.stdout,
        )

    renderer: structlog.types.Processor
    if settings.LOG_FORMAT == "json":
        renderer = structlog.processors.JSONRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer()

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.dev.set_exc_info,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            redact_event,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Reduce noise from libraries
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)


def get_logger(name: str) -> structlog.BoundLogger:
    # structlog.get_logger is untyped upstream; cast to keep strict mypy happy.
    return cast(structlog.BoundLogger, structlog.get_logger(name))
