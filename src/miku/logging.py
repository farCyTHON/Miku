"""Allowlisted JSON diagnostics: never serialize arbitrary messages or exceptions."""

import json
import logging
from datetime import UTC, datetime
from enum import StrEnum
from typing import TextIO
from uuid import UUID

from miku.config import LogLevel
from miku.domain.models import DecisionEffect, DecisionReason, StrictModel


class LogEvent(StrEnum):
    APPLICATION_STARTED = "application_started"
    CONFIGURATION_REJECTED = "configuration_rejected"
    POLICY_DECISION = "policy_decision"
    UNSTRUCTURED_SUPPRESSED = "unstructured_suppressed"
    STORE_INTEGRITY_FAILURE = "store_integrity_failure"
    RECOVERY_ALERT = "recovery_alert"
    CONTROL_PLANE_TERMINATED = "control_plane_terminated"
    CONTROL_PLANE_SHUTDOWN_INCOMPLETE = "control_plane_shutdown_incomplete"
    CONTROL_REQUEST_FAILED = "control_request_failed"


class LogPayload(StrictModel):
    """Only closed enums and opaque correlation IDs can enter diagnostic logs.

    ``reason_code`` carries only closed machine codes (store failure codes for
    ``store_integrity_failure``), never native messages, paths or payloads.
    ``seq`` is the failing audit sequence number for chain-verification failures.
    """

    event: LogEvent
    request_id: UUID | None = None
    decision: DecisionEffect | None = None
    reason: DecisionReason | None = None
    reason_code: str | None = None
    seq: int | None = None


class SafeEventFilter(logging.Filter):
    """Sanitize records before handlers can format or capture sensitive input."""

    def filter(self, record: logging.LogRecord) -> bool:
        payload = (
            record.msg
            if isinstance(record.msg, LogPayload)
            else LogPayload(event=LogEvent.UNSTRUCTURED_SUPPRESSED)
        )
        safe_record = logging.LogRecord(
            name="miku",
            level=record.levelno,
            pathname="",
            lineno=0,
            msg=payload,
            args=(),
            exc_info=None,
        )
        safe_record.created = record.created
        record.__dict__.clear()
        record.__dict__.update(safe_record.__dict__)
        return True


class SafeJsonFormatter(logging.Formatter):
    """Discard free text, arbitrary extras, stack traces, and exception details."""

    def format(self, record: logging.LogRecord) -> str:
        payload = (
            record.msg
            if isinstance(record.msg, LogPayload)
            else LogPayload(event=LogEvent.UNSTRUCTURED_SUPPRESSED)
        )
        data = payload.model_dump(mode="json", exclude_none=True)
        data["timestamp"] = datetime.fromtimestamp(record.created, UTC).isoformat()
        data["level"] = {
            logging.DEBUG: "DEBUG",
            logging.INFO: "INFO",
            logging.WARNING: "WARNING",
            logging.ERROR: "ERROR",
            logging.CRITICAL: "CRITICAL",
        }.get(record.levelno, "UNKNOWN")
        return json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def configure_logging(level: LogLevel = "INFO", *, stream: TextIO | None = None) -> logging.Logger:
    """Configure only Miku's logger, leaving root/third-party handlers untouched."""
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise ValueError("Unsupported log level")
    logger = logging.getLogger("miku")
    logger.setLevel(level)
    logger.propagate = False
    for event_filter in logger.filters[:]:
        if isinstance(event_filter, SafeEventFilter):
            logger.removeFilter(event_filter)
    event_filter = SafeEventFilter()
    logger.addFilter(event_filter)
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()
    handler = logging.StreamHandler(stream)
    handler.addFilter(event_filter)
    handler.setFormatter(SafeJsonFormatter())
    logger.addHandler(handler)
    return logger


def log_event(
    event: LogEvent,
    *,
    request_id: UUID | None = None,
    decision: DecisionEffect | None = None,
    reason: DecisionReason | None = None,
    reason_code: str | None = None,
    seq: int | None = None,
    level: int = logging.INFO,
) -> None:
    """Emit a schema-validated event without accepting arbitrary diagnostic text."""
    payload = LogPayload(
        event=event,
        request_id=request_id,
        decision=decision,
        reason=reason,
        reason_code=reason_code,
        seq=seq,
    )
    logging.getLogger("miku").log(level, payload)
