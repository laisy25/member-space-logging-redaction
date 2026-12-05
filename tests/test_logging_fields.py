"""字段表：每行 JSON 必须齐全 12 个字段，ts 是 ISO 8601 UTC 毫秒。"""

from __future__ import annotations

import json
import re

from app.core.logging import LOG_FIELDS, bind_request_context, get_logger, reset_request_context

ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def test_every_field_present(log_stream) -> None:
    get_logger("app.test").info("hello")
    line = log_stream.getvalue().strip()
    payload = json.loads(line)

    assert set(LOG_FIELDS).issubset(payload.keys())
    assert ISO_RE.match(payload["ts"]), payload["ts"]
    assert payload["level"] == "INFO"
    assert payload["logger"] == "app.test"
    assert payload["msg"] == "hello"
    assert payload["env"] == "test"
    # 缺值写 null，不是丢字段
    assert payload["request_id"] is None
    assert payload["status"] is None


def test_single_line_output(log_stream) -> None:
    """一条记录 = 一行；多行会让 Docker 日志驱动按行切分时错位。"""
    get_logger("app.test").info("multi\nline-ish message")
    raw = log_stream.getvalue()
    assert raw.rstrip("\n").count("\n") == 0
    assert json.loads(raw)["msg"] == "multi\nline-ish message"


def test_context_fields_are_bound_and_reset(log_stream) -> None:
    log = get_logger("app.test")
    tokens = bind_request_context(
        request_id="req-1",
        org_id="11111111-1111-1111-1111-111111111111",
        site_id="22222222-2222-2222-2222-222222222222",
        user_id="33333333-3333-3333-3333-333333333333",
    )
    log.info("inside")
    reset_request_context(tokens)
    log.info("outside")

    inside, outside = [json.loads(x) for x in log_stream.getvalue().splitlines()]
    assert inside["request_id"] == "req-1"
    assert inside["org_id"].endswith("1111")
    assert outside["request_id"] is None


def test_explicit_extra_wins_over_context(log_stream) -> None:
    """记录上的显式字段优先于上下文变量（中间件就是这么写 route/status 的）。"""
    log = get_logger("app.test")
    tokens = bind_request_context(request_id="ctx-id")
    log.info("access", extra={"request_id": "explicit-id", "route": "/healthz", "status": 200})
    reset_request_context(tokens)
    payload = json.loads(log_stream.getvalue().strip())
    assert payload["request_id"] == "explicit-id"
    assert payload["route"] == "/healthz"
    assert payload["status"] == 200


def test_extra_values_are_redacted_by_filter(log_stream) -> None:
    """脱敏发生在序列化之前：extra 里的敏感键在落盘文本里就已经是占位符。"""
    log = get_logger("app.test")
    log.info(
        "member.created",
        extra={
            "member_id": "m-1",
            "payload": {"password": "Pa55w0rd", "note": "电话 13800138000"},
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig-value",
        },
    )
    raw = log_stream.getvalue()
    payload = json.loads(raw.strip())
    assert "Pa55w0rd" not in raw
    assert "13800138000" not in raw
    assert "eyJhbGciOiJIUzI1NiJ9" not in raw
    assert payload["payload"]["password"] == "[REDACTED]"
    assert payload["payload"]["note"] == "电话 138****8000"
    assert payload["authorization"] == "[REDACTED]"


def test_exception_traceback_is_redacted(log_stream) -> None:
    """异常文本也可能带敏感值，序列化前同样要脱敏。"""
    log = get_logger("app.test")
    try:
        raise ValueError("bad token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig-value 13800138000")
    except ValueError:
        log.exception("failed")
    raw = log_stream.getvalue()
    assert "13800138000" not in raw
    assert "[JWT]" in raw
    payload = json.loads(raw.strip())
    assert "exc" in payload
