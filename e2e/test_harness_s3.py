"""Tests for e2e S3 helpers, listing, and client operations."""

from __future__ import annotations

import pytest

import harness.suite as suite_mod
from harness.ssh import HarnessError

from harness_test_support import _FakeS3Client, _install_fake_aws, _s3_mat


def _s3_response(status=200, *, code="", message="", body=b"", etag="", headers=None):
    from harness.s3 import S3Response

    merged = dict(headers or {})
    if etag:
        merged["etag"] = etag
    return S3Response(status=status, headers=merged, body=body, code=code, message=message)


def _list_xml(entries, *, truncated=False, token=None):
    from xml.sax.saxutils import escape

    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
        "<IsTruncated>" + ("true" if truncated else "false") + "</IsTruncated>",
    ]
    if token:
        parts.append(f"<NextContinuationToken>{escape(token)}</NextContinuationToken>")
    for key, etag, size in entries:
        parts.append(
            f"<Contents><Key>{escape(key)}</Key><ETag>{escape(etag)}</ETag>"
            f"<Size>{size}</Size></Contents>"
        )
    parts.append("</ListBucketResult>")
    return "".join(parts).encode()


def test_s3_helpers_fail_closed_on_transport_auth_and_404_absence(tmp_path, monkeypatch):
    from harness.s3 import S3TransportError

    mat = _s3_mat(tmp_path)
    client = _FakeS3Client(lambda op, key, **kwargs: _s3_response(404, code="NoSuchKey"))
    monkeypatch.setattr(suite_mod, "_s3_client", lambda m, **kwargs: client)
    assert suite_mod.s3_get(mat, "missing") is None
    assert suite_mod.s3_exists(mat, "missing") is False
    suite_mod.s3_delete(mat, "missing")

    client.handler = lambda op, key, **kwargs: _s3_response(404, code="NotFound")
    assert suite_mod.s3_exists(mat, "missing") is False

    errors = [
        _s3_response(403, code="AccessDenied", message="Access Denied"),
        S3TransportError("Could not connect to the endpoint URL: http://gateway.invalid"),
        _s3_response(404, code="NoSuchBucket", message="no bucket"),
        _s3_response(500, code="InternalError", message="please retry"),
    ]
    for error in errors:
        client.handler = lambda op, key, _error=error, **kwargs: _error
        with pytest.raises(HarnessError):
            suite_mod.s3_get(mat, "key")
        with pytest.raises(HarnessError):
            suite_mod.s3_exists(mat, "key")
        with pytest.raises(HarnessError):
            suite_mod.s3_delete(mat, "key")
    client.handler = lambda op, key, **kwargs: _s3_response(403, code="AccessDenied")
    with pytest.raises(HarnessError):
        suite_mod.s3_put(mat, "key", b"data")


def test_s3_list_fails_closed_and_accepts_empty_forms(tmp_path, monkeypatch):
    mat = _s3_mat(tmp_path)
    for body in (b"", _list_xml([])):
        client = _FakeS3Client(lambda op, key, _body=body, **kwargs: _s3_response(200, body=_body))
        monkeypatch.setattr(suite_mod, "_s3_client", lambda m, _client=client, **kwargs: _client)
        assert suite_mod.s3_list(mat, "prefix/") == []

    objects = _list_xml([
        ("prefix/b", '"e2"', 2),
        ("prefix/a", '"e1"', 1),
    ])
    client = _FakeS3Client(lambda op, key, **kwargs: _s3_response(200, body=objects))
    monkeypatch.setattr(suite_mod, "_s3_client", lambda m, **kwargs: client)
    assert suite_mod.s3_list(mat, "prefix/") == ["prefix/a", "prefix/b"]
    assert suite_mod.s3_list_objects(mat, "prefix/") == {
        "prefix/a": {"etag": "e1", "size": 1},
        "prefix/b": {"etag": "e2", "size": 2},
    }

    pages = [
        _list_xml([("prefix/a", '"e1"', 1)], truncated=True, token="token-2"),
        _list_xml([("prefix/b", '"e2"', 2)]),
    ]

    def paged(op, prefix, **kwargs):
        token = kwargs.get("continuation_token")
        return _s3_response(200, body=pages[1] if token else pages[0])

    client = _FakeS3Client(paged)
    monkeypatch.setattr(suite_mod, "_s3_client", lambda m, **kwargs: client)
    assert suite_mod.s3_list(mat, "prefix/") == ["prefix/a", "prefix/b"]
    list_calls = [call for call in client.calls if call[0] == "list-objects-v2"]
    assert len(list_calls) == 2
    assert list_calls[1][2]["continuation_token"] == "token-2"

    bad_responses = [
        _s3_response(403, code="AccessDenied", message="denied"),
        _s3_response(500, code="InternalError", message="please retry"),
        _s3_response(200, body=b"{not-json"),
        _s3_response(200, body=b"<ListBucketResult><Contents><Key>a</Key></Contents></ListBucketResult>"),
        _s3_response(200, body=b"<ListBucketResult><Contents><Key>a</Key><ETag>e</ETag><Size>x</Size></Contents></ListBucketResult>"),
        _s3_response(200, body=b"<ListBucketResult><IsTruncated>maybe</IsTruncated></ListBucketResult>"),
        _s3_response(200, body=_list_xml([("prefix/a", '"e"', 1)], truncated=True)),
        _s3_response(200, body=b"<OtherRoot/>"),
    ]
    for result in bad_responses:
        client.handler = lambda op, key, _result=result, **kwargs: _result
        with pytest.raises(HarnessError):
            suite_mod.s3_list(mat, "prefix/")


def test_s3_client_sigv4_keepalive_and_conditional_operations(tmp_path, monkeypatch):
    from harness.s3 import S3Client, parse_list_objects_v2

    fake = _install_fake_aws(tmp_path, monkeypatch, page_size=1)
    client = S3Client(fake.endpoint, "logical-bucket", "access-key", "secret-key")
    try:
        created = client.put_object("a/one", b"one", if_none_match="*")
        assert created.ok and created.etag
        duplicate = client.put_object("a/one", b"two", if_none_match="*")
        assert duplicate.status == 412 and duplicate.precondition_failed
        stale = client.put_object("a/one", b"two", if_match="stale")
        assert stale.status == 412 and stale.precondition_failed
        updated = client.put_object("a/one", b"two", if_match=created.etag)
        assert updated.ok and updated.etag != created.etag
        fetched = client.get_object("a/one")
        assert fetched.ok and fetched.body == b"two" and fetched.etag == updated.etag
        head = client.head_object("a/one")
        assert head.ok and head.etag == updated.etag
        missing = client.get_object("a/missing")
        assert missing.status == 404 and missing.not_found
        assert client.head_object("a/missing").not_found
        stale_delete = client.delete_object("a/one", if_match=created.etag)
        assert stale_delete.status == 412 and stale_delete.precondition_failed
        client.put_object("a/two", b"two")
        first = client.list_objects_v2("a/")
        page = parse_list_objects_v2(first)
        assert page["is_truncated"] is True
        second = client.list_objects_v2("a/", continuation_token=page["next_continuation_token"])
        assert [item["key"] for item in parse_list_objects_v2(second)["contents"]] == ["a/two"]
        deleted = client.delete_object("a/one", if_match=updated.etag)
        assert deleted.ok
        assert client.get_object("a/one").not_found
        requests = fake.state()["requests"]
        assert requests
        for request in requests:
            authorization = request["headers"]["authorization"]
            assert authorization.startswith(
                "AWS4-HMAC-SHA256 Credential=access-key/"
            )
            assert "SignedHeaders=host;x-amz-content-sha256;x-amz-date" in authorization
            assert request["headers"]["x-amz-date"]
            assert request["headers"]["x-amz-content-sha256"]
    finally:
        client.close()
