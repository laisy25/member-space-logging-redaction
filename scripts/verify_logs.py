"""容器/本地日志流校验（验收 ④ + 脱敏落地）。

用法：
    python scripts/verify_logs.py <日志文件> [--min-access N]

断言：
  1. 至少 N 条 logger=app.access 的 JSON 行（说明访问日志由中间件输出）
  2. 不存在 uvicorn 默认访问日志行（INFO: 1.2.3.4:port - "GET /x HTTP/1.1" 200）
  3. 所有行都是合法 JSON（说明没有第二种格式混入）
  4. 样本 PII 明文一个都不出现，且掩码占位符出现
"""

from __future__ import annotations

import argparse
import json
import re
import sys

# uvicorn 默认访问日志两种常见形态
UVICORN_ACCESS_PATTERNS = (
    re.compile(r'^[A-Z]+:\s+\S+ - "(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \S+ HTTP/\d\.\d" \d{3}'),
    re.compile(r' - "(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \S+ HTTP/\d\.\d" \d{3}'),
)

# 与 tests/test_redaction_values.py、容器冒烟请求体保持一致的样本
FORBIDDEN_PLAINTEXT = (
    "13800138000",
    "11010119900307777X",
    "zhang.san@example.com",
    "6222021234567890123",
    "eyJhbGciOiJIUzI1NiJ9",
    "Pa55w0rd-For-Test-Only",
)
EXPECTED_MARKERS = ("[REDACTED]", "138****8000", "z***@example.com")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("path")
    parser.add_argument("--min-access", type=int, default=1)
    args = parser.parse_args()

    raw = open(args.path, encoding="utf-8", errors="replace").read()
    lines = [line for line in raw.splitlines() if line.strip()]
    if not lines:
        print("FAIL: 日志为空")
        return 1

    problems: list[str] = []
    access_rows = 0
    json_rows = 0

    for line in lines:
        for pattern in UVICORN_ACCESS_PATTERNS:
            if pattern.search(line):
                problems.append(f"出现 uvicorn 默认访问日志行: {line[:120]!r}")
        try:
            row = json.loads(line)
        except ValueError:
            problems.append(f"非 JSON 行（说明混入了第二种日志格式）: {line[:120]!r}")
            continue
        json_rows += 1
        if row.get("logger") == "app.access":
            access_rows += 1

    if access_rows < args.min_access:
        problems.append(f"app.access 行数 {access_rows} < 期望 {args.min_access}")

    for needle in FORBIDDEN_PLAINTEXT:
        if needle in raw:
            problems.append(f"明文未脱敏: {needle}")

    for marker in EXPECTED_MARKERS:
        if marker not in raw:
            problems.append(f"缺少脱敏占位符: {marker}")

    print(f"log file        {args.path}")
    print(f"lines           {len(lines)}")
    print(f"json lines      {json_rows}")
    print(f"app.access rows {access_rows}")
    print(f"uvicorn default access rows  {sum(1 for p in problems if 'uvicorn 默认访问日志' in p)}")
    print("")

    if problems:
        print("FAIL")
        for problem in problems:
            print(f"  - {problem}")
        return 1

    print("PASS: 只有中间件输出的单行 JSON，无 uvicorn 默认访问日志，样本 PII 全部脱敏")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
