# 单行 JSON 日志 + 落盘前脱敏（工单 S2-INFRA-026）
# 以非 root 运行；uvicorn 用 --no-access-log，应用内 configure_logging() 再兜底一次。
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    LOG_ENV=prod \
    LOG_LEVEL=INFO \
    LOG_BODY_WHITELIST=/api/v1/members

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY scripts ./scripts
COPY benchmarks ./benchmarks

RUN useradd --system --uid 10001 --create-home appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

# --no-access-log：关掉 uvicorn 自己的访问日志
# 应用启动时 configure_logging() 还会禁用 uvicorn.access logger 作为兜底
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
