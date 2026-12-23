import json
import time
from http.client import HTTPException
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from providers import ProviderError

BASE_URL = "https://api.deepseek.com"
KEY_FILE = Path.home() / ".config/zabbix-ai/deepseek-api.key"
SUPPORTED_MODELS = {"deepseek-flash", "deepseek-v4-pro"}


def strict_json(raw):
    def reject_constant(value):
        raise ValueError("Non-finite JSON number")

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON field")
            result[key] = value
        return result

    data = json.loads(raw, parse_constant=reject_constant,
                      object_pairs_hook=unique_object)
    json.dumps(data, allow_nan=False)
    return data


def read_usage(raw):
    if not isinstance(raw, dict):
        return None

    def counts(data, names):
        if not isinstance(data, dict):
            return {}
        return {k: data[k] for k in names
                if type(data.get(k)) is int and data[k] >= 0}

    usage = counts(raw, (
        "prompt_tokens", "completion_tokens", "total_tokens",
        "prompt_cache_hit_tokens", "prompt_cache_miss_tokens"
    ))
    for key, names in (
        ("prompt_tokens_details", ("cached_tokens",)),
        ("completion_tokens_details", ("reasoning_tokens",))
    ):
        detail = counts(raw.get(key), names)
        if detail:
            usage[key] = detail
    return usage or None


def generate_json(system_prompt, user_prompt, model="deepseek-flash",
                  effort="none", max_tokens=2048, timeout=90):
    if model not in SUPPORTED_MODELS:
        raise ValueError("Unsupported DeepSeek model")
    if effort not in {"none", "low", "high", "max"}:
        raise ValueError("Invalid reasoning effort")
    if type(max_tokens) is not int or not 1 <= max_tokens <= 8192:
        raise ValueError("Invalid output token limit")

    api_key = KEY_FILE.read_text().strip()
    if not api_key:
        raise RuntimeError("DeepSeek API key is empty")

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ],
        "response_format": {"type": "json_object"},
        "thinking": {"type": "disabled" if effort == "none" else "enabled"},
        "max_tokens": max_tokens,
        "stream": False
    }
    if effort != "none":
        payload["reasoning_effort"] = effort

    req = Request(BASE_URL + "/chat/completions",
                  data=json.dumps(payload, ensure_ascii=False,
                                  allow_nan=False).encode("utf-8"),
                  headers={"Authorization": f"Bearer {api_key}",
                           "Content-Type": "application/json"},
                  method="POST")

    metadata = {
        "provider": "deepseek", "model": model,
        "reasoning_effort": effort, "request_id": None,
        "http_status": None, "finish_reason": None,
        "usage": None, "usage_state": "unknown"
    }
    started = time.monotonic()

    def elapsed():
        return round(time.monotonic() - started, 3)

    def fail(code):
        metadata["response_time_seconds"] = elapsed()
        raise ProviderError(code, metadata) from None

    try:
        with urlopen(req, timeout=timeout) as response:
            metadata["http_status"] = response.status
            body = response.read()
    except HTTPError as exc:
        metadata["http_status"] = exc.code
        exc.close()
        fail(f"http_{exc.code}")
    except (URLError, TimeoutError, OSError, HTTPException):
        fail("connection_or_timeout")

    try:
        result = strict_json(body)
    except (ValueError, TypeError, RecursionError):
        fail("invalid_api_response")
    if not isinstance(result, dict):
        fail("invalid_api_response")

    for field, value in (("model", result.get("model")),
                         ("request_id", result.get("id"))):
        if isinstance(value, str):
            metadata[field] = value
    usage = read_usage(result.get("usage"))
    metadata["usage"] = usage
    if usage is not None:
        metadata["usage_state"] = (
            "reported" if {"prompt_tokens", "completion_tokens"} <= usage.keys()
            else "incomplete"
        )

    try:
        choice = result["choices"][0]
        reason = choice["finish_reason"]
        content = choice["message"].get("content")
    except (KeyError, IndexError, TypeError, AttributeError):
        fail("missing_completion")

    if isinstance(reason, str):
        metadata["finish_reason"] = reason
    if reason != "stop":
        fail("incomplete_output")
    if not isinstance(content, str) or not content.strip():
        fail("empty_or_invalid_content")

    try:
        data = strict_json(content)
    except (ValueError, TypeError, RecursionError):
        fail("invalid_json_output")
    if not isinstance(data, dict):
        fail("output_not_object")

    metadata["response_time_seconds"] = elapsed()
    return {**metadata, "result": data}
