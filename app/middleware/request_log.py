"""请求日志中间件（纯 ASGI 实现）。

职责：
  * 生成或沿用 X-Request-ID，并回写到响应头；
  * 绑定 request_id / org_id / site_id / user_id 到日志上下文；
  * 请求结束后输出唯一一条访问日志（logger=app.access），替代 uvicorn 默认访问日志；
  * 请求体与响应体默认不记录；仅白名单路由记录，且同样经过脱敏 Filter。

用纯 ASGI 而不是 BaseHTTPMiddleware：后者会把响应包成流、多一层 anyio
任务，且对 background task / StreamingResponse 有已知副作用；这里只需要
在 send 里补一个响应头，纯 ASGI 更轻。
"""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from typing import Any, Awaitable, Callable, Iterable

from ..core import redaction_rules as R
from ..core.logging import bind_request_context, reset_request_context

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

# 只接受可打印、无控制字符的 request id，长度 1-64；否则重新生成。
# 目的：拒绝通过 X-Request-ID 注入换行/伪造日志行的日志投毒。
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

_HEADER_ORG = b"x-org-id"
_HEADER_SITE = b"x-site-id"
_HEADER_USER = b"x-user-id"
_HEADER_REQUEST_ID = b"x-request-id"


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers") or []:
        if key.lower() == name:
            try:
                return value.decode("latin-1")
            except Exception:  # pragma: no cover
                return None
    return None


def sanitize_request_id(raw: str | None) -> str | None:
    if not raw:
        return None
    candidate = raw.strip()
    return candidate if _REQUEST_ID_RE.match(candidate) else None


def _uuid_or_none(raw: str | None) -> str | None:
    if raw and _UUID_RE.match(raw.strip()):
        return raw.strip().lower()
    return None


def _decode_body(raw: bytes, declared: int) -> Any:
    """把抓到的 body 转成可记录的结构；超限只记长度，非 JSON 只记文本片段。"""
    if declared > R.MAX_BODY_BYTES:
        return {"truncated": True, "bytes": declared}
    if not raw:
        return None
    text = raw[: R.MAX_BODY_BYTES].decode("utf-8", errors="replace")
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return {"format": "text", "body": text[:512]}
    return parsed


class RequestLogMiddleware:
    """一条请求 → 一条访问日志。"""

    def __init__(
        self,
        app: ASGIApp,
        *,
        whitelist: Iterable[str] | None = None,
        logger_name: str = "app.access",
    ) -> None:
        self.app = app
        self.whitelist = frozenset(whitelist if whitelist is not None else R.body_whitelist())
        self.logger = logging.getLogger(logger_name)

    def _whitelisted(self, path: str, route: str | None) -> bool:
        return path in self.whitelist or (route is not None and route in self.whitelist)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or "/"
        method = scope.get("method") or "GET"
        incoming_id = sanitize_request_id(_header(scope, _HEADER_REQUEST_ID))
        request_id = incoming_id or uuid.uuid4().hex

        org_id = _uuid_or_none(_header(scope, _HEADER_ORG))
        site_id = _uuid_or_none(_header(scope, _HEADER_SITE))
        user_id = _uuid_or_none(_header(scope, _HEADER_USER))

        tokens = bind_request_context(
            request_id=request_id, org_id=org_id, site_id=site_id, user_id=user_id
        )
        started = time.perf_counter()

        req_chunks: list[bytes] = []
        res_chunks: list[bytes] = []
        req_total = {"n": 0}
        res_total = {"n": 0}
        status_holder = {"status": 500}
        whitelist_now = {"value": self._whitelisted(path, None)}

        async def receive_wrapper() -> Message:
            message = await receive()
            if message["type"] == "http.request" and whitelist_now["value"]:
                chunk = message.get("body", b"")
                if req_total["n"] < R.MAX_BODY_BYTES:
                    req_chunks.append(chunk)
                    req_total["n"] += len(chunk)
            return message

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = int(message.get("status", 500))
                headers = list(message.get("headers") or [])
                headers.append((_HEADER_REQUEST_ID, request_id.encode("latin-1")))
                message = {**message, "headers": headers}
                # 路由模板在路由阶段才写回 scope，这里已可读
                route = getattr(scope.get("route"), "path", None)
                if route and self._whitelisted(path, route):
                    whitelist_now["value"] = True
            elif message["type"] == "http.response.body" and whitelist_now["value"]:
                chunk = message.get("body", b"")
                if res_total["n"] < R.MAX_BODY_BYTES:
                    res_chunks.append(chunk)
                    res_total["n"] += len(chunk)
            await send(message)

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
            route = getattr(scope.get("route"), "path", None) or path
            fields: dict[str, Any] = {
                "request_id": request_id,
                "org_id": org_id,
                "site_id": site_id,
                "user_id": user_id,
                "route": route,
                "status": status_holder["status"],
                "duration_ms": duration_ms,
                "method": method,
            }
            if whitelist_now["value"]:
                req_raw = b"".join(req_chunks)
                res_raw = b"".join(res_chunks)
                fields["req_body"] = _decode_body(req_raw, len(req_raw))
                fields["res_body"] = _decode_body(res_raw, len(res_raw))
            self.logger.info("access", extra=fields)
            reset_request_context(tokens)
