"""请求日志中间件：request_id 生成/沿用/校验、回写响应头、一条访问日志。"""

from __future__ import annotations

from conftest import access_lines

ORG = "11111111-1111-1111-1111-111111111111"
SITE = "22222222-2222-2222-2222-222222222222"
USER = "33333333-3333-3333-3333-333333333333"


def test_generated_request_id_is_echoed(build_client) -> None:
    client, buf = build_client()
    resp = client.get("/healthz")

    assert resp.status_code == 200
    rid = resp.headers["x-request-id"]
    assert len(rid) == 32 and all(c in "0123456789abcdef" for c in rid)

    rows = access_lines(buf)
    assert len(rows) == 1
    assert rows[0]["request_id"] == rid
    assert rows[0]["route"] == "/healthz"
    assert rows[0]["status"] == 200
    assert isinstance(rows[0]["duration_ms"], float)
    assert rows[0]["method"] == "GET"


def test_incoming_request_id_is_reused(build_client) -> None:
    """沿用上游请求头，跨服务串一条链路——这是工单的硬要求。"""
    client, buf = build_client()
    resp = client.get("/healthz", headers={"X-Request-ID": "upstream.req-42"})

    assert resp.headers["x-request-id"] == "upstream.req-42"
    assert access_lines(buf)[0]["request_id"] == "upstream.req-42"


def test_invalid_request_id_is_replaced(build_client) -> None:
    """带换行/超长的头会被丢弃并重新生成，否则等于把日志行交给调用方拼。"""
    client, buf = build_client()
    resp = client.get("/healthz", headers={"X-Request-ID": "bad id\nforged: line"})

    rid = resp.headers["x-request-id"]
    assert rid != "bad id\nforged: line"
    assert "\n" not in rid
    assert len(rid) == 32
    assert access_lines(buf)[0]["request_id"] == rid


def test_org_site_user_are_read_from_headers(build_client) -> None:
    """只记内部 UUID，不记姓名：头里放非 UUID 时留 null，不做自由文本透传。"""
    client, buf = build_client()
    client.get("/healthz", headers={"X-Org-Id": ORG, "X-Site-Id": SITE, "X-User-Id": USER})
    row = access_lines(buf)[0]
    assert row["org_id"] == ORG
    assert row["site_id"] == SITE
    assert row["user_id"] == USER

    buf.truncate(0)
    buf.seek(0)
    client.get("/healthz", headers={"X-User-Id": "member-name-plain-text"})
    assert access_lines(buf)[0]["user_id"] is None


def test_forged_context_headers_do_not_break_request_id(build_client) -> None:
    """伪造/超长的身份头一律置 null，且不影响 request_id 的生成与回写。

    这三个头在生产由网关按登录态覆写；直连应用时可能是任意文本，
    所以只接受 UUID 形状，其它值既不落日志也不进 SQL 条件。
    """
    client, buf = build_client()
    resp = client.get(
        "/healthz",
        headers={
            "X-Org-Id": "not-a-uuid OR 1=1",
            "X-Site-Id": "x" * 5000,
            "X-User-Id": "../../etc/passwd",
        },
    )
    assert resp.status_code == 200
    rid = resp.headers["x-request-id"]
    assert len(rid) == 32
    row = access_lines(buf)[0]
    assert row["org_id"] is None
    assert row["site_id"] is None
    assert row["user_id"] is None
    assert row["request_id"] == rid
    assert "1=1" not in buf.getvalue()
    assert "../../etc/passwd" not in buf.getvalue()


def test_route_template_is_used_for_parameterised_paths(build_client) -> None:
    """记录路由模板 /api/v1/members/{member_id}，而不是把 UUID 写进 route 字段。"""
    client, buf = build_client()
    client.get("/api/v1/members/9d1b0f7e-0000-4000-8000-000000000000")
    row = access_lines(buf)[0]
    assert row["route"] == "/api/v1/members/{member_id}"
    assert row["status"] == 200


def test_one_access_line_per_request(build_client) -> None:
    client, buf = build_client()
    for _ in range(3):
        client.get("/healthz")
    assert len(access_lines(buf)) == 3


def test_404_is_logged_without_body(build_client) -> None:
    client, buf = build_client()
    resp = client.get("/no-such-route")
    assert resp.status_code == 404
    rows = access_lines(buf)
    assert len(rows) == 1
    assert rows[0]["status"] == 404
    assert "req_body" not in rows[0]


def test_request_id_context_does_not_leak_between_requests(build_client) -> None:
    """ContextVar 隔离：并发/连续请求之间不串 request_id。"""
    client, buf = build_client()
    client.get("/healthz", headers={"X-Request-ID": "req-aaa"})
    resp = client.get("/healthz", headers={"X-Request-ID": "req-bbb"})
    assert resp.headers["x-request-id"] == "req-bbb"
    ids = [row["request_id"] for row in access_lines(buf)]
    assert ids == ["req-aaa", "req-bbb"]
