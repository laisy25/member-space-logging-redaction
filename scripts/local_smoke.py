"""本地冒烟：真起一个 uvicorn 进程，打真实请求，抓 stdout 当「日志流」校验。

用途：在没有 Docker 的机器上复现「容器日志」那一步的等价证据——
uvicorn 用 `--no-access-log` 启动，加上 configure_logging() 的兜底，
stdout 里应当只有中间件输出的单行 JSON。

    python scripts/local_smoke.py --out evidence/local-run.txt
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]

PAYLOAD = {
    "nickname": "member-a",
    "password": "Pa55w0rd-For-Test-Only",
    "contact": {
        "mobile": "13800138000",
        "email": "zhang.san@example.com",
        "id_card": "11010119900307777X",
        "bank_card": "6222021234567890123",
    },
    "tokens": [
        {
            "access_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZW1iZXItYSJ9.c2lnbmF0dXJlLXZhbHVl",
            "refresh_token": "tok-def",
        }
    ],
}


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_ready(client: httpx.Client, base: str, deadline: float) -> None:
    while time.time() < deadline:
        try:
            if client.get(f"{base}/healthz").status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.15)
    raise SystemExit("uvicorn 未在超时内就绪")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="evidence/local-run.txt")
    args = parser.parse_args()

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    env = {
        **os.environ,
        "LOG_ENV": "local",
        "LOG_LEVEL": "INFO",
        "LOG_BODY_WHITELIST": "/api/v1/members",
        "PYTHONUNBUFFERED": "1",
    }

    out_path = ROOT / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # 直接落文件而不是 PIPE：Windows 匿名管道默认只有 ~4 KiB，日志把管道写满后
    # 事件循环会卡在 write 上，请求随之超时。落文件同时也是最接近
    # `docker logs` 的证据形态（容器 stdout 也是被日志驱动写盘的）。
    log_file = out_path.open("w", encoding="utf-8", newline="\n")

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--no-access-log",
        ],
        cwd=str(ROOT),
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )

    transcript: list[str] = []
    exit_code = 0
    try:
        # trust_env=False：不让系统代理接管本地回环请求
        with httpx.Client(trust_env=False, timeout=5.0) as client:
            wait_ready(client, base, time.time() + 20)

            requests = [
                ("GET", "/healthz", None, {}),
                ("POST", "/api/v1/members", PAYLOAD, {"X-Request-ID": "local.pipeline-1"}),
                ("GET", "/api/v1/members/9d1b0f7e-0000-4000-8000-000000000000", None, {}),
                (
                    "POST",
                    "/api/v1/members",
                    PAYLOAD,
                    {
                        "X-Org-Id": "11111111-1111-1111-1111-111111111111",
                        "X-Site-Id": "22222222-2222-2222-2222-222222222222",
                        "X-User-Id": "33333333-3333-3333-3333-333333333333",
                    },
                ),
                ("GET", "/healthz", None, {"X-Request-ID": "bad id with spaces"}),
            ]
            for method, path, body, headers in requests:
                resp = client.request(method, f"{base}{path}", json=body, headers=headers)
                line = (
                    f"{method} {path} -> {resp.status_code} "
                    f"x-request-id={resp.headers.get('x-request-id')}"
                )
                transcript.append(line)
                print(line, flush=True)
    finally:
        time.sleep(0.3)
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()
            proc.wait()
        exit_code = proc.returncode if proc.returncode is not None else 0
        log_file.close()

    stdout = out_path.read_text(encoding="utf-8")

    print("== request transcript ==")
    for line in transcript:
        print(line)
    print("")
    print(f"uvicorn exit code: {exit_code}")
    print(f"stdout lines: {len([x for x in stdout.splitlines() if x.strip()])}")
    print(f"written: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
