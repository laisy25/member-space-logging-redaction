"""会员空间平台 · 日志与脱敏模块（工单 S2-INFRA-026）。

本模块只做两件事：统一 JSON 日志、落盘前脱敏。业务路由仅作为
可运行的样例，用于验证中间件、白名单与 uvicorn 访问日志关闭。
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .core.logging import configure_logging, get_logger
from .middleware.request_log import RequestLogMiddleware

log = get_logger("app")


def create_app(*, log_env: str | None = None) -> FastAPI:
    """装配应用。生产入口 ``uvicorn app.main:app`` 直接调用本函数。"""
    configure_logging(env=log_env)

    app = FastAPI(
        title="member-space logging kit",
        description="single-line JSON logging + pre-serialisation redaction",
        version="1.0.0",
    )
    # 白名单从环境变量 LOG_BODY_WHITELIST 读取，默认空（请求体不记录）
    app.add_middleware(RequestLogMiddleware)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/v1/members")
    async def create_member(payload: dict[str, Any], request: Request) -> JSONResponse:
        """样例：请求/响应体在白名单里，因此会被记录——但先脱敏。"""
        member_id = str(uuid.uuid4())
        body = {
            "id": member_id,
            "org_id": request.headers.get("x-org-id"),
            "echo_nickname": payload.get("nickname"),
        }
        log.info(
            "member.created",
            extra={"member_id": member_id, "route": "/api/v1/members", "status": 201},
        )
        return JSONResponse(body, status_code=201)

    @app.get("/api/v1/members/{member_id}")
    async def read_member(member_id: str) -> dict[str, str]:
        """样例：不在白名单，因此不记录任何请求/响应体。"""
        return {"id": member_id, "status": "fictional"}

    return app


app = create_app()
