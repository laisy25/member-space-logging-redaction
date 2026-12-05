"""请求体/响应体默认不记录；白名单路由记录，且同样走脱敏。"""

from __future__ import annotations

import json

from conftest import access_lines

SENSITIVE_PAYLOAD = {
    "nickname": "member-a",
    "password": "Pa55w0rd-For-Test-Only",
    "contact": {
        "mobile": "13800138000",
        "email": "zhang.san@example.com",
        "id_card": "11010119900307777X",
    },
    "tokens": [{"access_token": "tok-abc", "refresh_token": "tok-def"}],
    "remark": "回访电话 13900139000，身份证 110101199003077771",
}

WHITELIST = "/api/v1/members"


def test_body_not_logged_by_default(build_client) -> None:
    client, buf = build_client()
    resp = client.post("/api/v1/members", json=SENSITIVE_PAYLOAD)
    assert resp.status_code == 201

    row = access_lines(buf)[0]
    assert "req_body" not in row and "res_body" not in row
    raw = buf.getvalue()
    assert "Pa55w0rd-For-Test-Only" not in raw
    assert "13800138000" not in raw


def test_body_logged_only_for_whitelisted_route(build_client) -> None:
    client, buf = build_client(WHITELIST)

    client.post("/api/v1/members", json=SENSITIVE_PAYLOAD)
    whitelisted = access_lines(buf)[-1]
    assert whitelisted["req_body"] is not None
    assert whitelisted["res_body"] is not None

    buf.truncate(0)
    buf.seek(0)
    client.get("/api/v1/members/9d1b0f7e-0000-4000-8000-000000000000")
    assert "req_body" not in access_lines(buf)[-1]


def test_whitelisted_body_is_redacted(build_client) -> None:
    """验收 ② 的线上形态：白名单体里的嵌套敏感键与值同样被处理。"""
    client, buf = build_client(WHITELIST)
    client.post("/api/v1/members", json=SENSITIVE_PAYLOAD)

    raw = buf.getvalue()
    row = access_lines(buf)[-1]
    body = row["req_body"]

    assert body["password"] == "[REDACTED]"
    assert body["contact"]["id_card"] == "[REDACTED]"
    assert body["tokens"][0]["access_token"] == "[REDACTED]"
    assert body["tokens"][0]["refresh_token"] == "[REDACTED]"
    assert body["contact"]["mobile"] == "138****8000"
    assert body["contact"]["email"] == "z***@example.com"
    assert body["nickname"] == "member-a"
    # 值级规则也要覆盖自由文本里的号码
    assert "13900139000" not in raw
    assert "110101199003077771" not in raw


def test_oversized_body_is_truncated_not_logged_in_full(build_client) -> None:
    """超过 4 KiB 只记长度，避免一条日志把日志盘打满。"""
    client, buf = build_client(WHITELIST)
    client.post("/api/v1/members", json={"nickname": "x" * 6000})

    row = access_lines(buf)[-1]
    assert row["req_body"]["truncated"] is True
    assert row["req_body"]["bytes"] >= 6000
    assert "x" * 6000 not in buf.getvalue()
