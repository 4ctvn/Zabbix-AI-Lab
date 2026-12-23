import fcntl
import json
import os
from datetime import datetime
from pathlib import Path
from uuid import UUID, uuid4
from providers import ProviderError, deepseek

PROVIDERS = {"deepseek": deepseek}
USAGE_LOG = Path(__file__).resolve().parent / "api-usage.jsonl"
LOG_FIELDS = (
    "model", "request_id", "reasoning_effort", "http_status",
    "finish_reason", "response_time_seconds", "usage", "usage_state"
)


def write_record(log, record):
    line = json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n"
    fcntl.flock(log.fileno(), fcntl.LOCK_EX)
    try:
        log.write(line)
        log.flush()
        os.fsync(log.fileno())
    finally:
        fcntl.flock(log.fileno(), fcntl.LOCK_UN)


def analyze_json(system_prompt, user_prompt, provider="deepseek", *, attempt_id=None, **options):
    if provider not in PROVIDERS:
        raise ValueError(f"Provider is not configured: {provider}")

    if attempt_id is None:
        attempt_id = str(uuid4())
    elif not isinstance(attempt_id, str) or str(UUID(attempt_id)) != attempt_id:
        raise ValueError("Invalid preallocated attempt ID")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
    with os.fdopen(os.open(USAGE_LOG, flags, 0o600), "a",
                   encoding="utf-8") as log:
        os.fchmod(log.fileno(), 0o600)

        def record(status, metadata=None, error=None):
            row = {
                "attempt_id": attempt_id,
                "timestamp": datetime.now().astimezone().isoformat(),
                "provider": provider, "status": status,
                "usage": None, "usage_state": "unknown"
            }
            if metadata is not None:
                row.update({k: metadata[k] for k in LOG_FIELDS
                            if k in metadata})
            if error is not None:
                row["error_code"] = error
            write_record(log, row)

        record("started")
        try:
            result = PROVIDERS[provider].generate_json(
                system_prompt, user_prompt, **options)
        except ProviderError as exc:
            record("error", exc.metadata, exc.code)
            raise
        except Exception:
            record("unknown_error", error="local_or_unexpected_error")
            raise

        record("success", result)
        return result
