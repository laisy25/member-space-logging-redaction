"""验收 ③：单条日志脱敏耗时 < 0.2 毫秒（pytest 内的性能冒烟）。"""

from __future__ import annotations

import statistics
import time

from app.core.redaction import redact_structure

BUDGET_MS = 0.2

# 接近真实访问日志的负载：12 个固定字段 + 白名单体（嵌套 dict/list）
RECORD = {
    "ts": "2026-12-06T04:00:00.000Z",
    "level": "INFO",
    "logger": "app.access",
    "msg": "access",
    "request_id": "9f1c2d3e4a5b6c7d8e9f0a1b2c3d4e5f",
    "org_id": "11111111-1111-1111-1111-111111111111",
    "site_id": "22222222-2222-2222-2222-222222222222",
    "user_id": "33333333-3333-3333-3333-333333333333",
    "route": "/api/v1/members",
    "status": 201,
    "duration_ms": 3.217,
    "env": "prod",
    "method": "POST",
    "req_body": {
        "nickname": "member-a",
        "password": "Pa55w0rd-For-Test-Only",
        "contact": {"mobile": "13800138000", "email": "zhang.san@example.com"},
        "items": [{"index": i, "note": "free text without pii"} for i in range(8)],
    },
}


def _measure(iterations: int = 2000) -> list[float]:
    samples: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        redact_structure(RECORD)
        samples.append((time.perf_counter() - start) * 1000.0)
    return samples


def test_redaction_budget_under_0_2_ms() -> None:
    samples = _measure(1000)
    median = statistics.median(samples)
    ordered = sorted(samples)
    p95 = ordered[int(len(ordered) * 0.95)]
    p99 = ordered[int(len(ordered) * 0.99)]
    assert median < BUDGET_MS, f"中位 {median:.3f} ms 超预算 {BUDGET_MS} ms"
    assert p95 < BUDGET_MS, f"p95 {p95:.3f} ms 超预算 {BUDGET_MS} ms"
    assert p99 < BUDGET_MS, f"p99 {p99:.3f} ms 超预算 {BUDGET_MS} ms"
