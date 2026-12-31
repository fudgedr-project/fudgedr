"""Shared e2e ownership lock stored in the SESSION bucket outside test state."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import threading
import time
from datetime import datetime, timedelta, timezone

from harness.s3 import (
    S3Client,
    S3ProtocolError,
    S3TransportError,
    parse_list_objects_v2,
)
from harness.session import Fixture
from harness.ssh import FailClosed, HarnessError, check_deadline

LOCK_KEY = "_e2e-locks/fudge-e2e.json"
TRANSIENT_RETRIES = 3
RETRY_BACKOFF = 0.05
_DEFAULT_LOCK_DEADLINE = object()
PROBE_CLEANUP_TIMEOUT = 60.0
VERIFY_CACHE_TTL = 1.0


def per_run_lock_namespace(fixture: Fixture) -> str:
    """Return the per-invocation lock scratch namespace sibling to the fixture prefix."""
    return f"{fixture.upstream_prefix}-locks/"


def _session_client(fixture: Fixture) -> S3Client:
    session = fixture.session
    return S3Client(
        session["s3_endpoint"],
        fixture.upstream_bucket,
        session["s3_access_key"],
        session["s3_access_secret"],
    )


def _list_objects_with_client(
    client: S3Client, prefix: str, *, deadline: float | None, error_prefix: str
) -> list[str]:
    keys: list[str] = []
    token: str | None = None
    while True:
        try:
            response = client.list_objects_v2(prefix, continuation_token=token, deadline=deadline)
        except S3TransportError as error:
            raise FailClosed(f"{error_prefix} {prefix}: {error}") from error
        if not response.ok:
            raise FailClosed(f"{error_prefix} {prefix}: {response.text}")
        try:
            page = parse_list_objects_v2(response)
        except S3ProtocolError as error:
            raise FailClosed(f"malformed per-run lock namespace listing for {prefix}: {error}") from error
        for item in page["contents"]:
            keys.append(item["key"])
        if not page["is_truncated"]:
            return sorted(set(keys))
        token = page["next_continuation_token"]
        if not isinstance(token, str) or not token:
            raise FailClosed(f"truncated per-run lock namespace listing missing token for {prefix}")
        if len(keys) > 10000:
            raise FailClosed(f"per-run lock namespace listing exceeded bound for {prefix}")


def list_per_run_lock_objects(fixture: Fixture, *, deadline: float | None = None) -> list[str]:
    prefix = per_run_lock_namespace(fixture)
    client = _session_client(fixture)
    try:
        return _list_objects_with_client(
            client, prefix, deadline=deadline, error_prefix="cannot list per-run lock namespace"
        )
    finally:
        client.close()


def cleanup_per_run_lock_namespace(fixture: Fixture, *, deadline: float | None = None) -> int:
    prefix = per_run_lock_namespace(fixture)
    client = _session_client(fixture)
    deleted = 0
    try:
        for key in _list_objects_with_client(
            client, prefix, deadline=deadline, error_prefix="cannot list per-run lock namespace"
        ):
            try:
                response = client.delete_object(key, deadline=deadline)
            except S3TransportError as error:
                raise FailClosed(f"cannot delete per-run lock object {key}: {error}") from error
            if not response.ok and not response.not_found:
                raise FailClosed(f"cannot delete per-run lock object {key}: {response.text}")
            deleted += 1
        if _list_objects_with_client(
            client, prefix, deadline=deadline, error_prefix="cannot list per-run lock namespace"
        ):
            raise FailClosed(f"per-run lock namespace {prefix} is not empty after cleanup")
        return deleted
    finally:
        client.close()


def lock_keys_for_fixture(fixture: Fixture) -> tuple[str, ...]:
    """Return order-independent per-host ownership lock keys for this fixture."""
    targets = sorted({host.ssh for host in fixture.hosts})
    if not targets:
        raise FailClosed("cannot derive ownership lock keys without fixture hosts")
    return tuple(
        f"_e2e-locks/fudge-e2e-host-{hashlib.sha256(target.encode()).hexdigest()[:16]}.json"
        for target in targets
    )


def lock_key_for_fixture(fixture: Fixture) -> str:
    """Return the order-independent sorted-host-set lock key for this fixture."""
    targets = sorted({host.ssh for host in fixture.hosts})
    if not targets:
        raise FailClosed("cannot derive ownership lock key without fixture hosts")
    digest = hashlib.sha256("\n".join(targets).encode()).hexdigest()[:12]
    return f"_e2e-locks/fudge-e2e-{digest}.json"


class OwnershipLost(FailClosed):
    pass


class TransientLockError(HarnessError):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _is_precondition_failure(text: str) -> bool:
    return "PreconditionFailed" in text or "412" in text


def _is_not_found(text: str) -> bool:
    if "NoSuchBucket" in text:
        return False
    return "NoSuchKey" in text or "404" in text or "Not Found" in text or "NotFound" in text


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError as error:
        raise FailClosed(f"expired lock owner pid {pid} cannot be verified inactive") from error
    return True


class OwnershipLock:
    def __init__(
        self,
        fixture: Fixture,
        invocation_id: str | None = None,
        ttl_seconds: int = 120,
        *,
        key: str | None = None,
        keys: tuple[str, ...] | list[str] | None = None,
        deadline: float | None = None,
        pid_check=None,
        probe: bool = True,
        transient_retries: int = TRANSIENT_RETRIES,
        retry_sleep=None,
    ) -> None:
        self.fixture = fixture
        if keys is not None:
            selected_keys = tuple(sorted(set(keys)))
        elif key is not None:
            selected_keys = (key,)
        else:
            selected_keys = (LOCK_KEY,)
        if not selected_keys:
            raise FailClosed("ownership lock requires at least one lock key")
        self.keys = selected_keys
        self.key = self.keys[0]
        self.invocation_id = invocation_id or f"e2e-{fixture.run_id}-{secrets.token_hex(4)}"
        self.ttl = ttl_seconds
        self.hostname = socket.gethostname()
        self.pid = os.getpid()
        self.etags: dict[str, str] = {}
        self.etag: str | None = None
        self.lost = False
        self.deadline = deadline
        self.pid_check = pid_check or _pid_alive
        self.probe = probe
        self.transient_retries = max(1, transient_retries)
        self.retry_sleep = retry_sleep or time.sleep
        self.transient_errors: list[str] = []
        self._client = _session_client(fixture)
        self._verified_at: float | None = None
        self._mu = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        fixture.workdir.mkdir(parents=True, exist_ok=True)

    def _client_call(self, what: str, fn, *, deadline=_DEFAULT_LOCK_DEADLINE):
        effective_deadline = self.deadline if deadline is _DEFAULT_LOCK_DEADLINE else deadline
        check_deadline(effective_deadline, "ownership lock command")
        try:
            return fn(effective_deadline)
        except S3TransportError as error:
            raise TransientLockError(f"{what}: {error}") from error

    def _head_etag(self, key: str, *, deadline=_DEFAULT_LOCK_DEADLINE) -> str | None:
        result = self._client_call(
            "cannot read ownership lock ETag",
            lambda effective: self._client.head_object(key, deadline=effective),
            deadline=deadline,
        )
        if not result.ok:
            if result.not_found:
                return None
            raise TransientLockError(f"cannot read ownership lock ETag: {result.text}")
        return result.etag

    def read_lock(self, key: str | None = None) -> tuple[dict | None, str | None]:
        lock_key = key or self.keys[0]
        result = self._client_call(
            "cannot read ownership lock",
            lambda effective: self._client.get_object(lock_key, deadline=effective),
        )
        if not result.ok:
            if result.not_found:
                return None, None
            raise TransientLockError(f"cannot read ownership lock: {result.text}")
        etag = result.etag
        if not etag:
            etag = self._head_etag(lock_key) or ""
        if not etag:
            raise FailClosed(f"ownership lock {lock_key} has an empty ETag")
        try:
            body = json.loads(result.body.decode("utf-8"))
        except Exception as error:
            raise FailClosed(f"ownership lock body is unreadable: {error}") from error
        if not isinstance(body, dict):
            raise FailClosed("ownership lock body is unreadable: not a JSON object")
        return body, etag

    def _body(self) -> dict:
        now = _utcnow()
        return {
            "invocation_id": self.invocation_id,
            "hostname": self.hostname,
            "pid": self.pid,
            "acquired_at": now.isoformat(),
            "heartbeat_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=self.ttl)).isoformat(),
            "ttl_seconds": self.ttl,
            "hosts": sorted({host.ssh for host in self.fixture.hosts}),
            "lock_keys": list(self.keys),
        }

    def _put_object(
        self,
        key: str,
        body: dict,
        *,
        if_none_match: str | None = None,
        if_match: str | None = None,
    ) -> tuple[bool, str | None, str]:
        payload = json.dumps(body)
        result = self._client_call(
            "ownership lock put failed",
            lambda effective: self._client.put_object(
                key,
                payload,
                if_none_match=if_none_match,
                if_match=if_match,
                deadline=effective,
            ),
        )
        if result.ok:
            etag = result.etag
            if not etag:
                etag = self._head_etag(key) or ""
            if not etag:
                raise FailClosed(f"ownership lock {key} returned an empty ETag")
            return True, etag, ""
        return False, None, result.text

    def _put_conditional(
        self,
        key: str,
        body: dict,
        *,
        if_none_match: str | None = None,
        if_match: str | None = None,
    ) -> tuple[bool, str | None, str]:
        return self._put_object(key, body, if_none_match=if_none_match, if_match=if_match)

    def _delete_object(
        self,
        key: str,
        *,
        if_match: str | None = None,
        deadline=_DEFAULT_LOCK_DEADLINE,
    ):
        return self._client_call(
            "ownership lock delete failed",
            lambda effective: self._client.delete_object(
                key, if_match=if_match, deadline=effective
            ),
            deadline=deadline,
        )

    def _probe_conditional_support(self) -> None:
        key = f"{per_run_lock_namespace(self.fixture)}probe-{self.invocation_id}-{secrets.token_hex(4)}"
        created = False
        deleted = False
        etag1: str | None = None
        etag2: str | None = None
        failure: BaseException | None = None
        try:
            try:
                # An ambiguous/nonzero create may still have created the object; treat
                # every create attempt as potentially created and verify via HEAD.
                created = True
                ok, etag1, stderr = self._put_object(key, {"probe": 1}, if_none_match="*")
            except BaseException:
                created = True
                raise
            if not ok or not etag1:
                raise FailClosed(f"ownership lock conditional probe create failed: {stderr}")
            ok, _, stderr = self._put_object(key, {"probe": 2}, if_none_match="*")
            if ok:
                raise FailClosed("ownership lock provider ignored If-None-Match on probe create")
            if not _is_precondition_failure(stderr):
                raise FailClosed(f"ownership lock probe duplicate create failed unexpectedly: {stderr}")
            ok, etag2, stderr = self._put_object(key, {"probe": 3}, if_match=etag1)
            if not ok or not etag2:
                raise FailClosed(f"ownership lock probe conditional update failed: {stderr}")
            ok, _, stderr = self._put_object(key, {"probe": 4}, if_match=etag1)
            if ok:
                raise FailClosed("ownership lock provider ignored stale If-Match on probe update")
            if not _is_precondition_failure(stderr):
                raise FailClosed(f"ownership lock probe stale update failed unexpectedly: {stderr}")
            stale_delete = self._delete_object(key, if_match="stale-" + etag2)
            if stale_delete.ok:
                raise FailClosed("ownership lock provider ignored stale If-Match on probe delete")
            if not _is_precondition_failure(stale_delete.text):
                raise FailClosed(f"ownership lock probe stale delete failed unexpectedly: {stale_delete.text}")
            current_delete = self._delete_object(key, if_match=etag2)
            if not current_delete.ok:
                raise FailClosed(
                    "ownership lock provider rejected conditional delete with current ETag: "
                    + (current_delete.text or f"HTTP {current_delete.status}")
                )
            deleted = True
            if self._head_etag(key) is not None:
                deleted = False
                raise FailClosed("ownership lock probe conditional delete did not remove the probe object")
        except BaseException as error:
            failure = error
        if created and not deleted:
            cleanup_error = self._cleanup_probe(key, etag2 or etag1)
            if cleanup_error:
                message = f"ownership lock probe cleanup failed: {cleanup_error}"
                if failure is not None:
                    raise FailClosed(f"{failure}; {message}") from failure
                raise FailClosed(message)
        if failure is not None:
            raise failure

    def _cleanup_probe(self, key: str, known_etag: str | None) -> str | None:
        # Use a fresh bounded context so cleanup still runs after the lock deadline expired.
        fresh_deadline = time.monotonic() + PROBE_CLEANUP_TIMEOUT
        head_error: str | None = None
        current_etag: str | None = None
        try:
            current_etag = self._head_etag(key, deadline=fresh_deadline)
        except Exception as error:
            head_error = str(error)
        if current_etag is None and head_error is None:
            return None
        delete_etag = current_etag or known_etag
        try:
            if delete_etag:
                cleanup = self._delete_object(key, if_match=delete_etag, deadline=fresh_deadline)
            else:
                cleanup = self._delete_object(key, deadline=fresh_deadline)
        except Exception as error:
            return f"HEAD {head_error or 'ok'}; delete error: {error}"
        if not cleanup.ok:
            return cleanup.text or f"HTTP {cleanup.status}"
        try:
            remaining = self._head_etag(key, deadline=fresh_deadline)
        except Exception as error:
            return f"post-delete HEAD failed: {error}"
        if remaining is not None:
            return "probe object remains after conditional delete"
        return None

    def _set_etag(self, key: str, etag: str | None) -> None:
        if not etag:
            raise FailClosed("ownership lock returned an empty ETag")
        self.etags[key] = etag
        self.etag = etag if key == self.keys[0] else self.etag

    def _release_keys(self, keys: tuple[str, ...] | list[str]) -> None:
        for key in reversed(list(keys)):
            etag = self.etags.pop(key, None)
            if not etag:
                continue
            result = self._delete_object(key, if_match=etag)
            if not result.ok and not (_is_precondition_failure(result.text) or _is_not_found(result.text)):
                raise FailClosed(f"ownership lock rollback delete failed for {key}: {result.text}")
        self.etag = self.etags.get(self.keys[0])

    def _acquire_single_key(self, key: str) -> None:
        body = self._body()
        ok, etag, stderr = self._put_conditional(key, body, if_none_match="*")
        if ok:
            self._set_etag(key, etag)
            return
        if not _is_precondition_failure(stderr):
            raise FailClosed(f"ownership lock conditional create failed: {stderr}")
        existing, existing_etag = self.read_lock(key)
        if existing is None:
            raise FailClosed("ownership lock disappeared during acquisition")
        expires = _parse_time(existing["expires_at"])
        if expires > _utcnow():
            raise FailClosed(
                f"e2e ownership lock {key} held by active invocation {existing.get('invocation_id')} "
                f"until {existing.get('expires_at')} on hosts {existing.get('hosts', [])}"
            )
        self._verify_previous_inactive(existing, key)
        if not existing_etag:
            raise FailClosed("ownership lock has an empty ETag")
        ok, etag, stderr = self._put_conditional(key, body, if_match=existing_etag)
        if not ok:
            raise FailClosed(f"ownership lock takeover failed: {stderr}")
        self._set_etag(key, etag)

    def acquire(self) -> None:
        with self._mu:
            check_deadline(self.deadline, "ownership lock acquisition")
            if self.probe:
                self._probe_conditional_support()
            acquired: list[str] = []
            try:
                for key in self.keys:
                    self._acquire_single_key(key)
                    acquired.append(key)
            except BaseException:
                try:
                    self._release_keys(acquired)
                except Exception:
                    pass
                self.etags.clear()
                self.etag = None
                raise
            self.lost = False
            self._verified_at = None
            self._start_heartbeat()

    def _verify_previous_inactive(self, existing: dict, key: str) -> None:
        hostname = existing.get("hostname")
        pid = existing.get("pid")
        if hostname != self.hostname or not isinstance(pid, int):
            raise FailClosed(
                f"expired ownership lock {key} owned by unverifiable invocation {existing.get('invocation_id')} "
                f"on {hostname} pid {pid}; operator recovery: verify no active invocation owns "
                f"s3://{self.fixture.upstream_bucket}/{key}, then delete that object or wait for expiry"
            )
        if self.pid_check(pid):
            raise FailClosed(f"expired lock owner pid {pid} is still active")

    def _record_transient(self, message: str) -> None:
        self.transient_errors.append(message)

    def _run_with_transient_retry(self, what: str, fn):
        last: TransientLockError | None = None
        for attempt in range(self.transient_retries):
            try:
                return fn()
            except TransientLockError as error:
                last = error
                self._record_transient(f"{what}: {error}")
                if attempt + 1 < self.transient_retries:
                    self.retry_sleep(RETRY_BACKOFF * (attempt + 1))
        assert last is not None
        raise last

    def _start_heartbeat(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self._thread.start()

    def _heartbeat_loop(self) -> None:
        interval = max(1.0, self.ttl / 3)
        while not self._stop.wait(interval):
            try:
                self.heartbeat()
            except OwnershipLost:
                self.lost = True
                return
            except TransientLockError as error:
                self._record_transient(f"heartbeat loop: {error}")
            except Exception as error:
                self._record_transient(f"heartbeat loop: {type(error).__name__}: {error}")

    def heartbeat(self) -> None:
        with self._mu:
            if self.lost:
                return

            def attempt() -> None:
                for key in self.keys:
                    existing, etag = self.read_lock(key)
                    if existing is None or existing.get("invocation_id") != self.invocation_id:
                        raise OwnershipLost("e2e ownership lock is held by another invocation")
                    if not etag:
                        raise TransientLockError("heartbeat read an empty ownership lock ETag")
                    body = self._body()
                    ok, new_etag, stderr = self._put_conditional(key, body, if_match=etag)
                    if not ok:
                        if _is_precondition_failure(stderr):
                            current, _ = self.read_lock(key)
                            if current is None or current.get("invocation_id") != self.invocation_id:
                                raise OwnershipLost("e2e ownership lock lost on heartbeat")
                            raise TransientLockError("heartbeat conditional update raced with a stale read")
                        raise TransientLockError(f"heartbeat conditional update failed: {stderr}")
                    self._set_etag(key, new_etag)

            try:
                self._run_with_transient_retry("heartbeat", attempt)
            except OwnershipLost:
                self.lost = True
                raise
            except TransientLockError as error:
                self._record_transient(f"heartbeat: {error}")
                return

    def verify(self) -> None:
        with self._mu:
            if self.lost:
                raise OwnershipLost("e2e ownership lock was lost")
            now = time.monotonic()
            if self._verified_at is not None and now - self._verified_at < VERIFY_CACHE_TTL:
                return

            def attempt() -> None:
                for key in self.keys:
                    existing, etag = self.read_lock(key)
                    if existing is None or existing.get("invocation_id") != self.invocation_id:
                        self.lost = True
                        raise OwnershipLost("e2e ownership lock is held by another invocation")
                    if not etag:
                        raise TransientLockError("verify read an empty ownership lock ETag")
                    # ETag fencing protects conditional writes; a verify GET may
                    # observe an older object version than our own latest
                    # heartbeat on an eventually consistent store. Ownership is
                    # still confirmed by our unique invocation_id and live expiry.
                    if _parse_time(existing["expires_at"]) <= _utcnow():
                        self.lost = True
                        raise OwnershipLost("e2e ownership lock expired")

            self._run_with_transient_retry("verify", attempt)
            self._verified_at = time.monotonic()

    def release(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        with self._mu:
            errors: list[str] = []
            for key in self.keys:
                etag = self.etags.get(key)
                if not etag:
                    continue
                try:
                    result = self._delete_object(key, if_match=etag)
                    if not result.ok:
                        text = result.text
                        if not (_is_precondition_failure(text) or _is_not_found(text)):
                            errors.append(f"{key}: {text}")
                finally:
                    self.etags.pop(key, None)
            self.etag = None
            self._verified_at = None
            if errors:
                raise FailClosed("ownership lock release failed: " + "; ".join(errors))
