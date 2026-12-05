"""脱敏性能基准（验收 ③）。

对齐工单口径：单条日志＝12 个固定字段 + 一个白名单记录的嵌套请求体，
即「一条完整访问日志在序列化之前被脱敏」的耗时。

    python benchmarks/bench_redaction.py            # 打印表格
    python benchmarks/bench_redaction.py --json     # 只输出机器可读结果

预算：p50 / p95 均 < 0.2 ms。
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.redaction import redact_structure  # noqa: E402

BUDGET_MS = 0.2

# 一条真实访问日志的形状：固定字段 + 白名单体（嵌套 dict / list / 字符串 PII）
ACCESS_RECORD = {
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
        "contact": {
            "mobile": "13800138000",
            "email": "zhang.san@example.com",
            "id_card": "11010119900307777X",
            "bank_card": "6222021234567890123",
        },
        "tokens": [{"access_token": "tok-abc", "refresh_token": "tok-def"}],
        "audit": [{"index": i, "note": "free text without pii"} for i in range(8)],
    },
}


def percentile(samples: list[float], pct: float) -> float:
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, int(len(ordered) * pct))
    return ordered[idx]


def run(iterations: int) -> dict:
    warmup = 200
    for _ in range(warmup):
        redact_structure(ACCESS_RECORD)

    samples: list[float] = []
    started = time.perf_counter()
    for _ in range(iterations):
        t0 = time.perf_counter()
        redact_structure(ACCESS_RECORD)
        samples.append((time.perf_counter() - t0) * 1000.0)
    wall = (time.perf_counter() - started) * 1000.0

    return {
        "iterations": iterations,
        "records": 1,
        "p50_ms": round(statistics.median(samples), 4),
        "p95_ms": round(percentile(samples, 0.95), 4),
        "p99_ms": round(percentile(samples, 0.99), 4),
        "max_ms": round(max(samples), 4),
        "mean_ms": round(statistics.fmean(samples), 4),
        "throughput_records_per_s": round(iterations / (wall / 1000.0), 1),
        "budget_ms": BUDGET_MS,
        "python": platform.python_version(),
        "platform": platform.platform(),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=20000)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    result = run(args.iterations)
    passed = result["p50_ms"] < BUDGET_MS and result["p95_ms"] < BUDGET_MS

    if args.json:
        print(json.dumps({**result, "passed": passed}, ensure_ascii=False))
        return 0 if passed else 1

    print("redaction benchmark (single access-log record, 15 fields + nested body)")
    print(f"python            {result['python']}")
    print(f"platform          {result['platform']}")
    print(f"iterations        {result['iterations']}")
    print("")
    print("metric            value")
    print("----------------  ---------------")
    print(f"p50               {result['p50_ms']:.4f} ms")
    print(f"mean              {result['mean_ms']:.4f} ms")
    print(f"p95               {result['p95_ms']:.4f} ms")
    print(f"p99               {result['p99_ms']:.4f} ms")
    print(f"max               {result['max_ms']:.4f} ms")
    print(f"throughput        {result['throughput_records_per_s']:.1f} rec/s")
    print("")
    print(f"budget            < {BUDGET_MS:.1f} ms  =>  {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
