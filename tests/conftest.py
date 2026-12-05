"""共享测试夹具：把日志输出接到内存流，逐个用例清理上下文。"""

from __future__ import annotations

import io
import json

import pytest

from app.core.logging import clear_request_context, configure_logging


@pytest.fixture(autouse=True)
def _clean_request_context():
    """每个用例前后清空 ContextVar，避免上文残留导致串号误判。"""
    clear_request_context()
    yield
    clear_request_context()


@pytest.fixture
def log_stream() -> io.StringIO:
    """把根 handler 换成内存流，返回该流。

    应用本身在 create_app() 里已经调用过一次 configure_logging()，
    这里再调一次只是替换 stream —— 也顺带验证了 configure_logging 的幂等性
    （重复调用不会叠出第二个 handler）。
    """
    buf = io.StringIO()
    configure_logging(stream=buf, env="test")
    return buf


def log_lines(buf: io.StringIO) -> list[dict]:
    """把流里的每一行解析成 dict（空行忽略）。"""
    rows: list[dict] = []
    for raw in buf.getvalue().splitlines():
        raw = raw.strip()
        if not raw:
            continue
        rows.append(json.loads(raw))
    return rows


def access_lines(buf: io.StringIO) -> list[dict]:
    return [row for row in log_lines(buf) if row.get("logger") == "app.access"]


@pytest.fixture
def build_client(monkeypatch):
    """建一个应用 + 一个内存日志流。

    顺序很重要：create_app() 内部会调用 configure_logging() 把 handler 指向
    stdout，所以必须在应用建好之后再换成内存流，否则捕获不到中间件的访问日志。
    """

    def _build(whitelist: str | None = None):
        if whitelist is None:
            monkeypatch.delenv("LOG_BODY_WHITELIST", raising=False)
        else:
            monkeypatch.setenv("LOG_BODY_WHITELIST", whitelist)
        from fastapi.testclient import TestClient

        from app.main import create_app

        application = create_app()
        buf = io.StringIO()
        configure_logging(stream=buf, env="test")
        return TestClient(application), buf

    return _build
