"""Shared fixtures, fakes, and constants for the split e2e harness unit tests."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from types import SimpleNamespace

import harness.session as session_mod
from harness.matrix import NEXTCLOUD
from harness.session import CREDENTIAL_ENV

FIXTURE_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
OTHER_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
FOUR_HOSTS = ("root@100.64.0.1", "root@100.64.0.2", "root@100.64.0.3", "root@100.64.0.4")

CRED_VALUES = {
    "s3_access_key": "env-access",
    "s3_access_secret": "env-secret-value",
    "s3_readonly_secret": "env-readonly-value",
    "s3_endpoint": "https://s3.env.test",
    "s3_bucket": "env-bucket",
    "healthchecks_api_key": "env-hc-api-value",
    "healthchecks_ping_key": "env-hc-ping-value",
    "tailscale_api_key": "env-ts-value",
}
HOSTS_ENV = "root@100.64.0.1,root@100.64.0.2,root@100.64.0.3"


def _clear_credential_env(monkeypatch) -> None:
    for env_name in CREDENTIAL_ENV.values():
        monkeypatch.delenv(env_name, raising=False)
    for name in list(os.environ):
        if name.startswith("FUDGE_E2E_HOST_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("FUDGE_E2E_HOSTS", raising=False)
    monkeypatch.delenv("FUDGE_E2E_CREDENTIALS_FILE", raising=False)
    monkeypatch.delenv("FUDGE_E2E_SESSION_FILE", raising=False)
    monkeypatch.delenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", raising=False)
    monkeypatch.delenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", raising=False)


def _set_credential_env(monkeypatch) -> None:
    for key, env_name in CREDENTIAL_ENV.items():
        monkeypatch.setenv(env_name, CRED_VALUES[key])



def _valid_info(host) -> dict:
    return {
        "hostname": host.hostname,
        "os_release": 'ID=debian\nVERSION_ID="13"\n',
        "docker_active": True,
        "uncloud_active": True,
        "uncloud_socket": True,
        "uncloud_machine": {"name": "", "id": ""},
        "uncloudd_version": "Version: 0.22.0",
        "binaries": {"/usr/local/bin/fudge": True, "/usr/local/bin/restic": True},
        "fudge_dirs": [],
        "units": [],
        "active_units": [],
        "containers": [],
        "volumes": [],
        "ssh_files": [],
        "ssh_pub_keys": {},
        "authorized_keys": [],
        "srv_nextcloud": [],
        "safety_paths": [],
        "scratch": [],
    }



_UNSET = object()


def _unit_fixture(
    tmp_path,
    monkeypatch,
    *,
    workdir=_UNSET,
    run_id="run-unit",
    profile=NEXTCLOUD,
    hosts=FOUR_HOSTS,
):
    _clear_credential_env(monkeypatch)
    for key in ("s3_access_key", "s3_access_secret", "s3_endpoint", "s3_bucket"):
        monkeypatch.setenv(CREDENTIAL_ENV[key], CRED_VALUES[key])
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_UPSTREAM_BUCKET", CRED_VALUES["s3_bucket"])
    monkeypatch.setenv("FUDGE_E2E_EXPECTED_S3_ENDPOINT", CRED_VALUES["s3_endpoint"])
    monkeypatch.setenv("FUDGE_E2E_RUN_ID", run_id)
    if workdir is _UNSET:
        workdir = Path(tmp_path) / "fixture" if tmp_path is not None else None
    return session_mod.new_fixture(workdir, profile=profile, hosts=hosts)


def _s3_mat(tmp_path, endpoint="http://gateway.invalid"):
    return SimpleNamespace(
        fixture=SimpleNamespace(workdir=tmp_path, logical_bucket="logical-bucket"),
        gateway=SimpleNamespace(
            endpoint=endpoint,
            creds=SimpleNamespace(
                prod_access_key="prod-key",
                prod_secret_key="prod-secret",
                live_access_key="live-key",
                live_secret_key="live-secret",
            ),
        ),
    )


def _completed(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)



class _FakeS3Client:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def _call(self, op, key=None, **kwargs):
        self.calls.append((op, key, kwargs))
        result = self.handler(op, key, **kwargs)
        if isinstance(result, BaseException):
            raise result
        return result

    def get_object(self, key, **kwargs):
        return self._call("get-object", key, **kwargs)

    def head_object(self, key, **kwargs):
        return self._call("head-object", key, **kwargs)

    def put_object(self, key, data, **kwargs):
        return self._call("put-object", key, data=data, **kwargs)

    def delete_object(self, key, **kwargs):
        return self._call("delete-object", key, **kwargs)

    def list_objects_v2(self, prefix="", **kwargs):
        return self._call("list-objects-v2", prefix, **kwargs)



LOCK_KEY = "_e2e-locks/unit-test-lock.json"


class _FakeS3Handle:
    def __init__(self, server):
        self._server = server
        self.endpoint = server.endpoint

    def state(self):
        return copy.deepcopy(self._server.state)

    def set_config(self, **updates):
        with self._server._lock:
            self._server.config.update(updates)

    def set_object(self, key, body, etag):
        with self._server._lock:
            self._server.state["objects"][key] = {"body": body, "etag": etag}

    def attach(self, fixture):
        fixture.session["s3_endpoint"] = self.endpoint
        return self

    def close(self):
        self._server.close()


class _FakeS3Server:
    """In-process path-style S3 stub with conditional-write and failure injection."""

    def __init__(self, config=None):
        import http.server
        import threading
        import urllib.parse
        import xml.sax.saxutils as saxutils

        self._lock = threading.RLock()
        self.state = {"objects": {}, "etag": 0, "requests": [], "failures": {}}
        self.config = dict(config or {})
        self._saxutils = saxutils
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _dispatch(self):
                outer._handle(self)

            def do_GET(self):
                self._dispatch()

            def do_HEAD(self):
                self._dispatch()

            def do_PUT(self):
                self._dispatch()

            def do_DELETE(self):
                self._dispatch()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.01), daemon=True
        )
        self.thread.start()
        self.endpoint = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        try:
            self.server.shutdown()
        finally:
            self.server.server_close()

    def _send(self, handler, status, body=b"", headers=None, *, head=False):
        if isinstance(body, str):
            body = body.encode("utf-8")
        handler.send_response(status)
        for name, value in (headers or {}).items():
            handler.send_header(name, value)
        if not head:
            handler.send_header("Content-Length", str(len(body)))
        else:
            handler.send_header("Content-Length", "0")
        handler.end_headers()
        if body and not head:
            handler.wfile.write(body)

    def _error(self, handler, status, code, message, *, head=False):
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f"<Error><Code>{self._saxutils.escape(code)}</Code>"
            f"<Message>{self._saxutils.escape(message)}</Message></Error>"
        )
        self._send(handler, status, xml, {"Content-Type": "application/xml"}, head=head)

    def _handle(self, handler):
        import urllib.parse

        split = urllib.parse.urlsplit(handler.path)
        path = urllib.parse.unquote(split.path).lstrip("/")
        parts = path.split("/", 1)
        bucket = parts[0]
        key = parts[1] if len(parts) > 1 else None
        query = urllib.parse.parse_qs(split.query, keep_blank_values=True)
        method = handler.command
        head = method == "HEAD"
        if key is None:
            if head:
                op = "head-bucket"
            elif method == "GET" and query.get("list-type", [""])[0] == "2":
                op = "list-objects-v2"
            else:
                op = method.lower() + "-bucket"
        else:
            op = {
                "GET": "get-object",
                "HEAD": "head-object",
                "PUT": "put-object",
                "DELETE": "delete-object",
            }.get(method, method.lower() + "-object")
        if_none = handler.headers.get("If-None-Match")
        if_match = handler.headers.get("If-Match")
        raw_body = b""
        if method == "PUT":
            length = int(handler.headers.get("Content-Length") or "0")
            raw_body = handler.rfile.read(length) if length else b""
        prefix = query.get("prefix", [None])[0]
        token = query.get("continuation-token", [None])[0]
        args = ["--key", key or ""]
        if prefix is not None:
            args.extend(["--prefix", prefix])
        if token is not None:
            args.extend(["--continuation-token", token])
        if if_none:
            args.extend(["--if-none-match", if_none])
        if if_match:
            args.extend(["--if-match", if_match])

        with self._lock:
            self.state["requests"].append({
                "op": op,
                "key": key or "",
                "args": args,
                "headers": {name.lower(): value for name, value in handler.headers.items()},
            })
            failures = self.state.setdefault("failures", {})
            injected = None
            for spec in self.config.get("fail", []):
                if spec.get("op") and spec["op"] != op:
                    continue
                if spec.get("key") and spec["key"] != (key or ""):
                    continue
                if spec.get("match") and spec["match"] not in " ".join(args):
                    continue
                sid = str(spec.get("id", json.dumps(spec, sort_keys=True)))
                remaining = failures.get(sid, spec.get("count", 1))
                if remaining > 0:
                    failures[sid] = remaining - 1
                    injected = spec
                    break
            if injected is not None:
                status = int(injected.get("status") or injected.get("rc", 500))
                if status < 400:
                    status = 500
                if injected.get("code"):
                    response = ("error", status, injected["code"], injected.get("message") or injected.get("stderr") or injected["code"])
                else:
                    text = injected.get("body") or injected.get("stderr", "error")
                    response = ("raw", status, text, None)
            else:
                response = self._operation(
                    op, key, query, raw_body, if_none, if_match, head
                )

        kind = response[0]
        if kind == "error":
            self._error(handler, response[1], response[2], response[3], head=head)
        elif kind == "raw":
            self._send(handler, response[1], response[2], head=head)
        elif kind == "response":
            _, status, body, headers = response
            self._send(handler, status, body, headers, head=head)
        elif kind == "head-response":
            _, status, headers = response
            self._send(handler, status, b"", headers, head=True)
        else:
            raise AssertionError(f"unexpected response kind {kind}")

    def _body_bytes(self, body):
        return body.encode("utf-8") if isinstance(body, str) else body

    def _operation(self, op, key, query, raw_body, if_none, if_match, head):
        objects = self.state.setdefault("objects", {})
        config = self.config
        if op == "head-bucket":
            status = int(config.get("head_bucket_status", 200))
            if status == 200:
                return ("head-response", 200, {})
            return ("error", status, config.get("head_bucket_code", "NoSuchBucket"), "bucket unavailable")
        if op == "list-objects-v2":
            prefix = query.get("prefix", [""])[0]
            token = query.get("continuation-token", [None])[0]
            keys = sorted(item_key for item_key in objects if item_key.startswith(prefix))
            try:
                start = int(token) if token else 0
            except ValueError:
                start = 0
            page_size = int(query.get("max-keys", [config.get("page_size", 1000)])[0])
            page = keys[start:start + max(1, page_size)]
            is_truncated = start + len(page) < len(keys)
            next_token = str(start + len(page)) if is_truncated else ""
            escape = self._saxutils.escape
            pieces = [
                '<?xml version="1.0" encoding="UTF-8"?>',
                '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
                f"<Name>{escape(query.get('bucket', ['logical-bucket'])[0])}</Name>",
                f"<Prefix>{escape(prefix)}</Prefix>",
                f"<KeyCount>{len(page)}</KeyCount>",
                f"<MaxKeys>{max(1, page_size)}</MaxKeys>",
                f"<IsTruncated>{'true' if is_truncated else 'false'}</IsTruncated>",
            ]
            if next_token:
                pieces.append(f"<NextContinuationToken>{next_token}</NextContinuationToken>")
            for item_key in page:
                item = objects[item_key]
                pieces.append(
                    f"<Contents><Key>{escape(item_key)}</Key>"
                    f"<ETag>{escape(item['etag'])}</ETag>"
                    f"<Size>{len(self._body_bytes(item['body']))}</Size></Contents>"
                )
            pieces.append("</ListBucketResult>")
            return ("response", 200, "".join(pieces), {"Content-Type": "application/xml"})
        if op == "get-object":
            item = objects.get(key)
            if item is None:
                return ("error", 404, "NoSuchKey", "The specified key does not exist.")
            return (
                "response", 200, self._body_bytes(item["body"]),
                {"ETag": item["etag"], "Content-Type": "application/octet-stream"},
            )
        if op == "head-object":
            item = objects.get(key)
            if item is None:
                return ("head-response", 404, {})
            return (
                "head-response", 200,
                {"ETag": item["etag"], "Content-Length": str(len(self._body_bytes(item["body"])))},
            )
        if op == "put-object":
            body = raw_body.decode("utf-8") if raw_body else ""
            existing = objects.get(key)
            ignore = bool(config.get("ignore_preconditions"))
            if config.get("ambiguous_create") and if_none in ("*", '"*"') and existing is None:
                objects[key] = {"body": body, "etag": '"ambiguous-created"'}
                return ("error", 500, "InternalError", "ambiguous create response")
            if not ignore:
                if if_none in ("*", '"*"') and existing is not None:
                    return ("error", 412, "PreconditionFailed", "412")
                if if_match is not None and (
                    existing is None or existing["etag"].strip('"') != if_match.strip('"')
                ):
                    return ("error", 412, "PreconditionFailed", "412")
            if config.get("empty_etag"):
                etag = ""
            else:
                self.state["etag"] = int(self.state.get("etag", 0)) + 1
                etag = f'"etag-{self.state["etag"]}"'
            objects[key] = {"body": body, "etag": etag}
            return ("response", 200, b"", {"ETag": etag})
        if op == "delete-object":
            existing = objects.get(key)
            ignore = bool(config.get("ignore_preconditions"))
            if config.get("reject_conditional_delete") and if_match is not None:
                return ("error", 501, "NotImplemented", "conditional delete not supported")
            if (
                config.get("fail_current_conditional_delete")
                and if_match is not None
                and existing is not None
                and existing["etag"].strip('"') == if_match.strip('"')
            ):
                return ("error", 500, "InternalError", "current conditional delete failed")
            if not ignore and if_match is not None and (
                existing is None or existing["etag"].strip('"') != if_match.strip('"')
            ):
                return ("error", 412, "PreconditionFailed", "412")
            objects.pop(key, None)
            return ("response", 200, b"", {})
        return ("error", 400, "InvalidRequest", f"unsupported fake S3 op: {op}")


def _install_fake_aws(tmp_path, monkeypatch, **config):
    import weakref

    server = _FakeS3Server(config)
    fake = _FakeS3Handle(server)
    weakref.finalize(fake, server.close)
    return fake


