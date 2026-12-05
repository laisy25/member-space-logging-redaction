"""统一日志：单行 JSON 到 stdout，脱敏在序列化之前完成。

为什么选 logging.Filter 而不是 structlog（README 有同一段说明）：
  1. 工单要求「脱敏在日志记录序列化之前执行」。Handler 上挂 Filter 的调用
     时机由 logging 模块保证在 Formatter.format() 之前，不依赖处理器链顺序，
     也不会被某个 logger 的处理器漏掉。
  2. 挂 Handler 而不是 logger，uvicorn / httpx / sqlalchemy 这些第三方
     logger 的日志同样经过脱敏，不会出现「自己的日志干净、别人的脏」。
  3. 运行时零额外依赖，单条脱敏预算（<0.2 ms）全部花在自己的代码上，
     不消耗在第三方处理器链的对象构造上。

字段（每行都齐全，缺值写 null）：
    ts level logger msg request_id org_id site_id user_id route status duration_ms env
"""

from __future__ import annotations

import json
import logging
import os
import sys
from contextvars import ContextVar, Token
from datetime import datetime, timezone
from typing import Any, TextIO

from .redaction import RedactionFilter, redact_text

# ---------------------------------------------------------------- 请求上下文
# 用 ContextVar 而不是全局字典：asyncio 下每个请求任务各自一份，
# 不会把 A 请求的 user_id 串到 B 请求的日志里。
_request_id: ContextVar[str | None] = ContextVar("log_request_id", default=None)
_org_id: ContextVar[str | None] = ContextVar("log_org_id", default=None)
_site_id: ContextVar[str | None] = ContextVar("log_site_id", default=None)
_user_id: ContextVar[str | None] = ContextVar("log_user_id", default=None)

# 对外固定字段顺序（字段表即 README 的那张表）
LOG_FIELDS: tuple[str, ...] = (
    "ts",
    "level",
    "logger",
    "msg",
    "request_id",
    "org_id",
    "site_id",
    "user_id",
    "route",
    "status",
    "duration_ms",
    "env",
)

_RESERVED_FIELDS = frozenset(logging.LogRecord("", 0, "", 0, "", None, None).__dict__) | {
    "message",
    "asctime",
    "taskName",
}

_LEVELS = {
    "CRITICAL": logging.CRITICAL,
    "ERROR": logging.ERROR,
    "WARNING": logging.WARNING,
    "INFO": logging.INFO,
    "DEBUG": logging.DEBUG,
}


def _iso_utc(created: float) -> str:
    """ISO 8601，UTC，毫秒精度，以 Z 结尾。"""
    return (
        datetime.fromtimestamp(created, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


class JsonFormatter(logging.Formatter):
    """一条记录 → 一行 JSON。字段固定，附加字段跟在后面。"""

    def __init__(self, env: str = "dev") -> None:
        super().__init__()
        self.env = env

    def format(self, record: logging.LogRecord) -> str:  # noqa: A003 - 覆盖基类
        payload: dict[str, Any] = {
            "ts": _iso_utc(record.created),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": getattr(record, "request_id", None) or _request_id.get(),
            "org_id": getattr(record, "org_id", None) or _org_id.get(),
            "site_id": getattr(record, "site_id", None) or _site_id.get(),
            "user_id": getattr(record, "user_id", None) or _user_id.get(),
            "route": getattr(record, "route", None),
            "status": getattr(record, "status", None),
            "duration_ms": getattr(record, "duration_ms", None),
            "env": self.env,
        }

        # 附加字段（method、req_body、res_body 等）——Filter 已脱敏
        for field, value in record.__dict__.items():
            if field in _RESERVED_FIELDS or field in payload:
                continue
            payload[field] = value

        if record.exc_info:
            payload["exc"] = redact_text(self.formatException(record.exc_info))

        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)


def bind_request_context(
    *,
    request_id: str | None = None,
    org_id: str | None = None,
    site_id: str | None = None,
    user_id: str | None = None,
) -> list[Token]:
    """绑定请求上下文，返回 token 列表供 reset 用。"""
    tokens: list[Token] = []
    if request_id is not None:
        tokens.append(_request_id.set(request_id))
    if org_id is not None:
        tokens.append(_org_id.set(org_id))
    if site_id is not None:
        tokens.append(_site_id.set(site_id))
    if user_id is not None:
        tokens.append(_user_id.set(user_id))
    return tokens


def reset_request_context(tokens: list[Token]) -> None:
    """按后进先出顺序还原上下文（跨请求不残留）。"""
    for token in reversed(tokens):
        token.var.reset(token)


def clear_request_context() -> None:
    """测试用：清空全部上下文变量。"""
    _request_id.set(None)
    _org_id.set(None)
    _site_id.set(None)
    _user_id.set(None)


def current_request_id() -> str | None:
    return _request_id.get()


def configure_logging(
    *,
    level: str | int | None = None,
    env: str | None = None,
    stream: TextIO | None = None,
) -> logging.Handler:
    """装配根 logger：单行 JSON handler + 脱敏 Filter，并关掉 uvicorn 访问日志。

    幂等：重复调用只替换根 handler，不会叠加重复输出。
    """
    log_level = level if level is not None else os.getenv("LOG_LEVEL", "INFO")
    if isinstance(log_level, str):
        log_level = _LEVELS.get(log_level.strip().upper(), logging.INFO)
    log_env = env if env is not None else os.getenv("LOG_ENV", "dev")

    handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
    handler.setFormatter(JsonFormatter(env=log_env))
    # 脱敏挂在 Handler 上：无论哪个 logger，进 handler 前一定先过滤
    handler.addFilter(RedactionFilter())

    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
        try:
            old.close()
        except Exception:  # pragma: no cover - 关不掉的旧 handler 不影响正确性
            pass
    root.addHandler(handler)
    root.setLevel(log_level)

    # 关闭 uvicorn 默认访问日志：禁用 logger 本体（--no-access-log 之外的兜底），
    # 避免出现「默认格式 + 未脱敏」的第二行。
    access = logging.getLogger("uvicorn.access")
    for old in list(access.handlers):
        access.removeHandler(old)
    access.propagate = False
    access.disabled = True

    # uvicorn / uvicorn.error 保留错误日志，但要经由我们的 handler 输出，
    # 否则会用自己的 handler 再写一份不带 request_id 的行。
    for name in ("uvicorn", "uvicorn.error"):
        lg = logging.getLogger(name)
        for old in list(lg.handlers):
            lg.removeHandler(old)
        lg.propagate = True

    # httpx / httpcore 的 INFO 行会把完整 URL（含 query 参数）写进日志，
    # 绕过结构化字段直接漏明文；压到 WARNING，异常仍可见。
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)

    return handler


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
