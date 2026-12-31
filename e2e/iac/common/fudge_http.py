"""Shared HTTP retry client for the demo IaC bootstrap/exercise/verify scripts."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any


def request(
    method: str,
    base_url: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 15,
    retries: int = 1,
    retry_delay: float = 1.0,
    accept_http_errors: tuple[int, ...] = (),
    error_preview: int = 300,
) -> tuple[int, bytes]:
    """Perform an HTTP request, retrying transport and non-accepted HTTP errors."""
    url = base_url + path
    last = "no response"
    open_request = opener.open if opener is not None else urllib.request.urlopen
    for attempt in range(retries):
        req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
        try:
            with open_request(req, timeout=timeout) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            payload = error.read()
            if error.code in accept_http_errors:
                return error.code, payload
            last = f"HTTP {error.code}: {payload[:error_preview]!r}"
        except Exception as error:  # connection refused while the app starts
            last = repr(error)
        if attempt + 1 < retries:
            time.sleep(retry_delay)
    raise RuntimeError(f"{method} {path} failed: {last}")


def request_json(
    method: str,
    base_url: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    body: bytes | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 15,
    retries: int = 1,
    retry_delay: float = 1.0,
    accept_http_errors: tuple[int, ...] = (),
    error_preview: int = 300,
) -> tuple[int, Any]:
    """Perform a JSON request and decode the response payload (raw dict on bad JSON)."""
    request_headers = dict(headers or {})
    if json_body is not None:
        body = json.dumps(json_body).encode()
        request_headers.setdefault("Content-Type", "application/json")
    request_headers.setdefault("Accept", "application/json")
    status, payload = request(
        method,
        base_url,
        path,
        headers=request_headers,
        body=body,
        opener=opener,
        timeout=timeout,
        retries=retries,
        retry_delay=retry_delay,
        accept_http_errors=accept_http_errors,
        error_preview=error_preview,
    )
    try:
        return status, json.loads(payload or b"{}")
    except Exception:
        return status, {"raw": payload[:error_preview].decode(errors="replace")}
