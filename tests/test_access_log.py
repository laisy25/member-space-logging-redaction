"""验收 ④：关闭 uvicorn 默认访问日志，容器里不得出现默认格式的访问日志行。"""

from __future__ import annotations

import logging
import re

from app.core.logging import JsonFormatter, configure_logging
from conftest import access_lines

# uvicorn 默认访问日志的形状：
#   INFO:     127.0.0.1:54612 - "GET /healthz HTTP/1.1" 200 OK
#   INFO:     ::1:54612 - "POST /api/v1/members HTTP/1.1" 201 Created
UVICORN_ACCESS_RE = re.compile(r'^[A-Z]+:\s+\S+ - ".* HTTP/\d\.\d" \d{3}')
UVICORN_ACCESS_HINT = re.compile(r' - "(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) ')


def test_uvicorn_access_logger_is_disabled() -> None:
    configure_logging(env="test")
    access = logging.getLogger("uvicorn.access")
    assert access.disabled is True
    assert access.handlers == []
    assert access.propagate is False


def test_uvicorn_error_logger_propagates_to_root() -> None:
    configure_logging(env="test")
    error = logging.getLogger("uvicorn.error")
    assert error.handlers == []
    assert error.propagate is True


def test_no_uvicorn_default_access_line_in_output(build_client) -> None:
    """打若干请求后，输出里只有我们的 JSON 行，没有任何 uvicorn 默认格式行。"""
    client, buf = build_client()

    for _ in range(5):
        client.get("/healthz")
    client.get("/api/v1/members/9d1b0f7e-0000-4000-8000-000000000000")

    raw = buf.getvalue()
    assert raw.strip(), "应当有日志输出"
    for line in raw.splitlines():
        assert not UVICORN_ACCESS_RE.match(line), f"出现 uvicorn 默认访问日志: {line!r}"
        assert not UVICORN_ACCESS_HINT.search(line), f"出现默认格式访问日志: {line!r}"

    rows = access_lines(buf)
    assert len(rows) == 6, "每次请求恰好一条访问日志，不能重复"
    assert all(row["msg"] == "access" for row in rows)


def test_httpx_request_logger_is_quieted() -> None:
    """httpx 的 INFO 行会打印完整 URL（含 query 参数），压到 WARNING 防明文旁路。"""
    configure_logging(env="test")
    assert logging.getLogger("httpx").level >= logging.WARNING
    assert logging.getLogger("httpcore").level >= logging.WARNING


def test_configure_logging_keeps_one_json_handler(log_stream) -> None:
    """重复装配不会叠出第二个 JSON handler（否则每次请求两行日志）。"""
    root = logging.getLogger()
    ours = lambda: [h for h in root.handlers if isinstance(h.formatter, JsonFormatter)]

    configure_logging(stream=log_stream, env="test")
    first = len(ours())
    configure_logging(stream=log_stream, env="test")
    second = len(ours())

    assert first == 1
    assert second == 1, "重复 configure_logging() 叠加了 handler"
