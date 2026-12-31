"""Minimal stdlib SigV4 S3 client with keep-alive for custom path-style endpoints."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import socket
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from harness.ssh import HarnessError, bounded_timeout, check_deadline

DEFAULT_REGION = "us-east-1"
DEFAULT_TIMEOUT = 60.0


class S3TransportError(HarnessError):
    """Transport-level failure (connection, timeout, malformed HTTP)."""


class S3ProtocolError(HarnessError):
    """Malformed S3 XML response."""


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find_child(element: ET.Element, name: str) -> ET.Element | None:
    for child in element:
        if _localname(child.tag) == name:
            return child
    return None


def _child_text(element: ET.Element, name: str) -> str | None:
    child = _find_child(element, name)
    if child is None:
        return None
    return child.text or ""


def _parse_error_body(body: bytes) -> tuple[str, str]:
    if not body.strip():
        return "", ""
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return "", body.decode("utf-8", errors="replace").strip()
    if _localname(root.tag) != "Error":
        return "", body.decode("utf-8", errors="replace").strip()
    return (_child_text(root, "Code") or "").strip(), (_child_text(root, "Message") or "").strip()


@dataclass
class S3Response:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    code: str = ""
    message: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def etag(self) -> str:
        return self.headers.get("etag", "").strip().strip('"')

    @property
    def text(self) -> str:
        parts = [f"HTTP {self.status}"]
        if self.code:
            parts.append(self.code)
        detail = self.message
        if not detail and self.body:
            detail = self.body.decode("utf-8", errors="replace").strip()
        if detail:
            parts.append(detail)
        return " ".join(parts)

    @property
    def not_found(self) -> bool:
        if self.code == "NoSuchBucket" or "NoSuchBucket" in self.text:
            return False
        return (
            self.status == 404
            or self.code in ("NoSuchKey", "NotFound", "404")
            or "NoSuchKey" in self.text
            or "Not Found" in self.text
            or "NotFound" in self.text
            or "404" in self.text
        )

    @property
    def precondition_failed(self) -> bool:
        return (
            self.status == 412
            or self.code == "PreconditionFailed"
            or "PreconditionFailed" in self.text
            or "412" in self.text
        )


def parse_list_objects_v2(response: S3Response) -> dict:
    """Parse a ListObjectsV2 XML response into a strict normalized page."""
    body = response.body or b""
    if not body.strip():
        return {"contents": [], "is_truncated": False, "next_continuation_token": None}
    try:
        root = ET.fromstring(body)
    except ET.ParseError as error:
        raise S3ProtocolError(f"list-objects-v2 returned malformed XML: {error}") from error
    if _localname(root.tag) != "ListBucketResult":
        raise S3ProtocolError(f"list-objects-v2 returned unexpected root element {root.tag!r}")
    contents: list[dict] = []
    for element in root:
        if _localname(element.tag) != "Contents":
            continue
        key = _child_text(element, "Key")
        etag = _child_text(element, "ETag")
        size_text = _child_text(element, "Size")
        if not isinstance(key, str) or not isinstance(etag, str) or size_text is None:
            raise S3ProtocolError("list-objects-v2 entry missing Key/ETag/Size")
        try:
            size = int(size_text)
        except ValueError as error:
            raise S3ProtocolError(f"list-objects-v2 entry has invalid Size {size_text!r}") from error
        contents.append({"key": key, "etag": etag.strip('"'), "size": size})
    truncated_text = (_child_text(root, "IsTruncated") or "false").strip().lower()
    if truncated_text not in ("true", "false", "1", "0"):
        raise S3ProtocolError(f"list-objects-v2 has invalid IsTruncated {truncated_text!r}")
    is_truncated = truncated_text in ("true", "1")
    token = _child_text(root, "NextContinuationToken")
    return {
        "contents": contents,
        "is_truncated": is_truncated,
        "next_continuation_token": token if token else None,
    }


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


class S3Client:
    """Path-style S3 client over stdlib http.client with SigV4 and keep-alive."""

    def __init__(
        self,
        endpoint: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        *,
        region: str = DEFAULT_REGION,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise HarnessError(f"invalid S3 endpoint: {endpoint!r}")
        self.endpoint = endpoint
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.default_timeout = timeout
        self.scheme = parsed.scheme
        self.hostname = parsed.hostname
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.netloc = parsed.netloc
        self.base_path = parsed.path.rstrip("/")
        self._conn: http.client.HTTPConnection | None = None
        self._conn_timeout: float | None = None
        self._mu = threading.Lock()

    def close(self) -> None:
        with self._mu:
            self._close_locked()

    def _close_locked(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
            self._conn_timeout = None

    def _connect_locked(self, timeout: float) -> http.client.HTTPConnection:
        if self._conn is not None and self._conn_timeout == timeout:
            return self._conn
        self._close_locked()
        if self.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                self.hostname, self.port, timeout=timeout
            )
        else:
            conn = http.client.HTTPConnection(self.hostname, self.port, timeout=timeout)
        self._conn = conn
        self._conn_timeout = timeout
        return conn

    def _path(self, key: str | None) -> str:
        bucket = urllib.parse.quote(self.bucket, safe="-_.~")
        if key is None:
            return f"{self.base_path}/{bucket}"
        encoded = urllib.parse.quote(key.lstrip("/"), safe="/-_.~")
        return f"{self.base_path}/{bucket}/{encoded}"

    def _canonical_query(self, query: list[tuple[str, str]]) -> str:
        encoded = sorted(
            (
                urllib.parse.quote(str(name), safe="-_.~"),
                urllib.parse.quote(str(value), safe="-_.~"),
            )
            for name, value in query
        )
        return "&".join(f"{name}={value}" for name, value in encoded)

    def _sign(
        self,
        method: str,
        path: str,
        canonical_query: str,
        payload_hash: str,
        amz_date: str,
        date_stamp: str,
    ) -> str:
        canonical_headers = (
            f"host:{self.netloc}\n"
            f"x-amz-content-sha256:{payload_hash}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "host;x-amz-content-sha256;x-amz-date"
        canonical_request = "\n".join([
            method,
            path,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash,
        ])
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ])
        date_key = _hmac_sha256(("AWS4" + self.secret_key).encode("utf-8"), date_stamp)
        region_key = _hmac_sha256(date_key, self.region)
        service_key = _hmac_sha256(region_key, "s3")
        signing_key = _hmac_sha256(service_key, "aws4_request")
        signature = hmac.new(
            signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

    def request(
        self,
        method: str,
        key: str | None = None,
        *,
        query: list[tuple[str, str]] | None = None,
        body: bytes | str = b"",
        headers: dict[str, str] | None = None,
        deadline: float | None = None,
        timeout: float | None = None,
    ) -> S3Response:
        label = f"S3 {method} {key or self.bucket}"
        check_deadline(deadline, label)
        effective_timeout = bounded_timeout(
            self.default_timeout if timeout is None else timeout, deadline, label
        )
        payload = body.encode("utf-8") if isinstance(body, str) else body
        payload_hash = hashlib.sha256(payload).hexdigest()
        now = time.gmtime()
        amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
        date_stamp = time.strftime("%Y%m%d", now)
        path = self._path(key)
        query_items = list(query or [])
        canonical_query = self._canonical_query(query_items)
        target = path + (f"?{canonical_query}" if canonical_query else "")
        request_headers = {
            "Host": self.netloc,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": self._sign(
                method, path, canonical_query, payload_hash, amz_date, date_stamp
            ),
        }
        if payload or method in ("PUT", "POST"):
            request_headers["Content-Length"] = str(len(payload))
        for name, value in (headers or {}).items():
            request_headers[name] = value

        last_error: BaseException | None = None
        for attempt in range(2):
            check_deadline(deadline, label)
            with self._mu:
                conn = self._connect_locked(effective_timeout)
                try:
                    conn.request(method, target, body=payload, headers=request_headers)
                    raw = conn.getresponse()
                    data = raw.read()
                    status = raw.status
                    response_headers = {name.lower(): value for name, value in raw.getheaders()}
                    if raw.will_close:
                        self._close_locked()
                except (OSError, http.client.HTTPException, socket.timeout) as error:
                    last_error = error
                    self._close_locked()
                    continue
            code, message = "", ""
            if not 200 <= status < 300:
                code, message = _parse_error_body(data)
                if not code:
                    code = {
                        403: "AccessDenied",
                        404: "NotFound",
                        412: "PreconditionFailed",
                    }.get(status, "")
                if not message:
                    message = data.decode("utf-8", errors="replace").strip()
            check_deadline(deadline, label)
            return S3Response(status=status, headers=response_headers, body=data, code=code, message=message)
        raise S3TransportError(f"{label} failed: {last_error}")

    def head_bucket(self, *, deadline: float | None = None) -> S3Response:
        return self.request("HEAD", None, deadline=deadline)

    def list_objects_v2(
        self,
        prefix: str = "",
        *,
        continuation_token: str | None = None,
        deadline: float | None = None,
    ) -> S3Response:
        query = [("list-type", "2"), ("prefix", prefix)]
        if continuation_token:
            query.append(("continuation-token", continuation_token))
        return self.request("GET", None, query=query, deadline=deadline)

    def get_object(self, key: str, *, deadline: float | None = None) -> S3Response:
        return self.request("GET", key, deadline=deadline)

    def head_object(self, key: str, *, deadline: float | None = None) -> S3Response:
        return self.request("HEAD", key, deadline=deadline)

    def put_object(
        self,
        key: str,
        body: bytes | str,
        *,
        if_none_match: str | None = None,
        if_match: str | None = None,
        deadline: float | None = None,
    ) -> S3Response:
        headers: dict[str, str] = {}
        if if_none_match:
            headers["If-None-Match"] = if_none_match
        if if_match:
            headers["If-Match"] = if_match
        return self.request("PUT", key, body=body, headers=headers, deadline=deadline)

    def delete_object(
        self,
        key: str,
        *,
        if_match: str | None = None,
        deadline: float | None = None,
    ) -> S3Response:
        headers: dict[str, str] = {}
        if if_match:
            headers["If-Match"] = if_match
        return self.request("DELETE", key, headers=headers, deadline=deadline)
