# 会员空间平台 · 结构化日志与落盘前脱敏过滤器

对应工单 **S2-INFRA-026**（Stage ii 数据与权限底座 / 云环境、CI/CD 与运维基础）。

单行 JSON 日志写到 stdout，由 Docker 日志驱动轮转落盘；脱敏在**序列化之前**完成，
所以从容器日志里拿到的那一行，敏感值已经不可能以明文出现。

- 统一出口：`app/core/logging.py`
- 脱敏引擎：`app/core/redaction.py` + 规则表 `app/core/redaction_rules.py`
- 请求日志中间件：`app/middleware/request_log.py`（纯 ASGI）
- 样例应用：`app/main.py`（只为证明中间件、白名单、uvicorn 访问日志关闭都在真实链路上生效）

## 1. 运行与测试

```bash
python -m pip install -r requirements.txt

# 测试（验收 ①②③④ 的用例全在这里）
python -m pytest

# 脱敏基准（验收 ③）
python benchmarks/bench_redaction.py

# 本地起真 uvicorn 打真请求，把 stdout 落成日志流并校验（等价于容器日志那一步）
python scripts/local_smoke.py --out evidence/local-run.txt
python scripts/verify_logs.py evidence/local-run.txt --min-access 5

# 容器
docker build -t logkit:ci .
docker run --rm -p 18080:8000 logkit:ci
docker logs <container> > container-logs.txt
python scripts/verify_logs.py container-logs.txt --min-access 4
```

`python -m pytest` 当前结果：**76 passed**（`evidence/tests.txt`）。
基准：p50 **0.043 ms**、p95 **0.048 ms**、p99 **0.069 ms**，预算 0.2 ms（`evidence/bench-redaction.txt`）。

`scripts/verify_logs.py` 的判定口径（验收 ④ 的机器判据）：

1. 文件里**每一行**都必须能 `json.loads` 成功——出现任何非 JSON 行即失败（uvicorn
   默认访问日志正是纯文本行，这一条同时兜住「混入第二种格式」）；
2. 每行都过一遍 uvicorn 默认访问日志正则
   `^[A-Z]+:\s+\S+ - "(GET|POST|…) \S+ HTTP/\d\.\d" \d{3}`，命中即失败；
3. `logger == "app.access"` 的行数 ≥ `--min-access`；
4. 样本 PII 明文（手机号、身份证、邮箱、银行卡、JWT、口令）一个都不出现，
   且 `[REDACTED]`、`138****8000`、`z***@example.com` 必须出现。

容器日志那次运行是 10 行、5 行 `app.access`，所以 workflow 里用
`--min-access 4` 作为下限（下限取 4 是为了容忍采集端丢最后一行的极端情况，
实际输出 5 行）；本地冒烟同样 5 行 `app.access`，用 `--min-access 5`。

## 2. 为什么选 logging.Filter，而不是 structlog

工单允许二选一，README 要说明选择。这里选 `logging.Filter`：

1. **时机是语言保证的**。Filter 挂在 Handler 上，logging 模块保证它在
   `Formatter.format()` 之前执行；structlog 的 processor 顺序由代码自己拼，
   一旦有人在链尾加一个处理器，脱敏就可能被绕过。
2. **覆盖第三方 logger**。挂 Handler 而不是某个 logger，uvicorn、httpx、
   sqlalchemy 写进来的记录同样过脱敏。自己的日志干净、依赖库的日志脏，
   是这类工单上线后最常见的漏点。
3. **零额外依赖、开销可控**。脱敏预算（<0.2 ms）全部花在自己的代码上，
   不消耗在第三方处理器链的对象构造上；实测单条 0.043 ms，约 2.2 万条/秒。

对应地，`configure_logging()` 还把 `httpx` / `httpcore` 压到 WARNING：它们的
INFO 行会打印完整 URL（含 query 参数），等于绕开结构化字段直接漏明文。

## 3. 字段表

每一条日志都包含下列字段；缺值写 `null`，不省略字段（便于日志平台建索引）。

| 字段 | 类型 | 来源 | 说明 |
| --- | --- | --- | --- |
| `ts` | string | 记录时间 | ISO 8601、UTC、毫秒精度、以 `Z` 结尾 |
| `level` | string | 日志级别 | `INFO` / `WARNING` / `ERROR` … |
| `logger` | string | logger 名 | 访问日志固定为 `app.access` |
| `msg` | string | 消息 | 访问日志固定为 `access` |
| `request_id` | string | 中间件 | 沿用请求头 `X-Request-ID`，否则生成 32 位 hex；同时回写响应头 |
| `org_id` | string \| null | 请求头 `X-Org-Id` | 只接受 UUID，非 UUID 记 `null`（不落自由文本） |
| `site_id` | string \| null | 请求头 `X-Site-Id` | 同上 |
| `user_id` | string \| null | 请求头 `X-User-Id` | 内部 UUID；不写姓名、手机号、邮箱 |
| `route` | string | 路由模板 | 形如 `/api/v1/members/{member_id}`，不是把 UUID 写进字段 |
| `status` | int \| null | 响应状态 | 请求完成后的状态码 |
| `duration_ms` | float \| null | 中间件计时 | 毫秒，保留 3 位小数 |
| `env` | string | `LOG_ENV` | 环境标识，默认 `dev`，容器内为 `prod` |

附加字段（仅访问日志与显式 `extra`）：`method`、`req_body`、`res_body`、`member_id`、
`exc`（异常文本，同样先脱敏）。

## 4. 脱敏规则表

### 4.1 键名规则（命中后值整体替换为 `[REDACTED]`）

| 规则 | 键名 | 补充 |
| --- | --- | --- |
| ① 整名命中 | `password`、`passwd`、`secret`、`token`、`access_token`、`refresh_token`、`authorization`、`cookie`、`totp`、`otp_code`、`id_card`、`bank_card` | 键名先归一：去空白、转小写、`-` 视同 `_` |
| ① 复合名 | `user_password`、`X-Authorization`、`id_card_no`、`bank_card_number` | 键名含复合名，或按 `_` 切段后命中敏感片段 |
| ① 部署扩展 | `LOG_REDACT_EXTRA_KEYS` 逗号分隔 | 进程启动时读取 |

### 4.2 值规则（对字符串值执行，顺序固定）

| 规则 | 命中 | 输出 | 说明 |
| --- | --- | --- | --- |
| ② JWT | 三段 base64url `eyJ…` | `[JWT]` | 先跑，避免被后面的数字规则切碎 |
| ③ 邮箱 | `local@domain.tld` | 首字符 + `***` + 域名，如 `z***@example.com` | 保留域名便于定位租户 |
| ④ 身份证 | 18 位（末位可为 `X`） | 首 1 位 + 16 个 `*` + 末 1 位 | 先于银行卡，避免 18 位被「保留后 4 位」 |
| ⑤ 银行卡 | 16–19 位 | 前 12–15 位转 `*`、保留后 4 位 | 如 `***************0123` |
| ⑥ 手机号 | 11 位、`1[3-9]` 开头 | 前 3 + `****` + 后 4，如 `138****8000` | 全部带数字边界断言，不切断长数字 |

递归：`dict` / `list` / `tuple` / `set` 逐层处理，深度上限 8（超出记 `[DEPTH-LIMIT]`），
自引用结构记 `[CYCLE]`。幂等：对已脱敏文本再跑一次结果不变（有用例断言）。

**匹配优先级（写死在 `VALUE_RULE_ORDER`，有用例钉住）**：JWT → 邮箱 → 身份证（18 位）
→ 银行卡（16–19 位）→ 手机号（11 位）。身份证必须排在银行卡之前：两者正则都能匹配
18 位纯数字，顺序反了就会把身份证按「只保留后 4 位」处理，掩码形状与工单不符。
前置规则先替换掉自己的片段（JWT 变 `[JWT]`、身份证变带 `*` 的形状），后续规则因此
不会再命中同一段文本。

**已知边界**：口令、密钥这类没有形状特征的值只能靠键名规则；自由文本里裸写的口令
不被识别（也不该被识别，否则自由文本会被大面积误伤）。用例
`test_free_text_password_without_sensitive_key_is_not_guessed` 把这条边界钉住。

### 4.3 请求体 / 响应体

默认**不记录**。只有 `LOG_BODY_WHITELIST`（逗号分隔的路由）声明的接口才记录，
且同样经过上面两条规则；超过 4 KiB 只记 `{"truncated": true, "bytes": N}`，
非 JSON 只记前 512 字符文本。

## 5. 关闭 uvicorn 默认访问日志（双保险）

1. 启动参数：`uvicorn app.main:app --no-access-log`（Dockerfile 的 `CMD` 就是这条）。
2. 应用内兜底：`configure_logging()` 清空 `uvicorn.access` 的 handler，并置
   `disabled = True`、`propagate = False`——即使部署方忘了加 `--no-access-log`，
   也不会出现「默认格式 + 未脱敏」的第二行。

可粘贴的两种写法：

```bash
# 命令行（Dockerfile 第 33 行 CMD 用的就是这条）
uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log
```

```python
# 进程内启动
import uvicorn
from app.core.logging import configure_logging

configure_logging()                      # 已在 import app.main 时调用，这里幂等重复一次
uvicorn.run("app.main:app", host="0.0.0.0", port=8000, access_log=False)
```

对应用例：`test_uvicorn_access_logger_is_disabled`（logger 本体被禁用）与
`test_no_uvicorn_default_access_line_in_output`（输出里没有默认格式行）。

`uvicorn` / `uvicorn.error` 保留（启动、崩溃信息有用），但 handler 被清空、改为向根
logger 传播，所以它们也走同一套 JSON + 脱敏，不会自带一份不带 `request_id` 的行。

### 5.1 身份头由网关覆写

`X-Org-Id` / `X-Site-Id` / `X-User-Id` 属于**信任边界在网关**的头：生产部署时由
网关（或反向代理）按登录态覆写这三个头，并在入口处剥掉客户端自带的值。应用侧只做
形状校验（必须是 UUID），非 UUID 一律记 `null`，既不写进日志也不作为后续 SQL 条件。
直连应用端口（绕过网关）的环境必须保证端口不对外暴露。对应用例：
`test_forged_context_headers_do_not_break_request_id`。

验收 ④ 的判定同时写在两处：用例 `test_no_uvicorn_default_access_line_in_output`
（正则匹配 uvicorn 默认格式），以及 `scripts/verify_logs.py`（对真实容器日志流）。

## 6. 生产可行性

- **性能**：脱敏在请求路径上是 O(字段数) 的纯 Python 循环，单条 0.043 ms；
  访问日志在请求结束后同步写一行（stdout 缓冲），不引入额外线程。
- **并发**：`request_id` / `org_id` / `site_id` / `user_id` 用 `ContextVar` 绑定，
  asyncio 下每个任务各自一份，不会串号；中间件用纯 ASGI 实现，不额外套一层
  `anyio` 任务，对 `StreamingResponse` 与 background task 无副作用。
- **幂等与重试**：日志写出失败不影响响应（`finally` 中记录）；日志本身按行幂等，
  重复采集不会产生半行（单行 JSON，无内嵌换行）。
- **超时与降级**：日志路径不做网络 IO，不设超时；白名单体超限即截断，保证单条
  日志有上界，避免刷盘打满。
- **真实来源**：字段值来自请求头与中间件计时；敏感配置全部走环境变量
  （`LOG_ENV`、`LOG_LEVEL`、`LOG_BODY_WHITELIST`、`LOG_REDACT_EXTRA_KEYS`），
  代码里不写死任何密钥或地址。
- **数据**：全部为虚构样本（`13800138000`、`11010119900307777X`、`example.com`、
  自造 JWT），不含真实个人信息或企业信息；交付物不出现客户名称。

## 7. CI

`.github/workflows/ci.yml` 两个 job：

- `test`：Python 3.11 + `python -m pytest` + 基准，上传 `evidence/`。
- `container-logs`：`docker build` → `docker run` → `curl` 打 5 个请求
  （含带 `X-Request-ID` 的、带非法 `X-Request-ID` 的）→ `docker logs` 落盘 →
  `scripts/verify_logs.py` 断言「无 uvicorn 默认访问日志行、样本 PII 全脱敏」
  → 上传 `container-logs.txt` 产物。

## 8. 对接点（其他工单）

| 对接点 | 现状 | 接进来时怎么改 |
| --- | --- | --- |
| 鉴权 / 会话 | 用请求头 `X-Org-Id` / `X-Site-Id` / `X-User-Id` 传入内部 UUID | 换成从 JWT 解出的 claim 后调用同一组 `bind_request_context()` |
| 配置中心 | 四个环境变量 | 换成配置中心的同名键，读取处只有 `configure_logging()` 与规则表 |
| 审计日志 | 本单只做运行日志 | 审计走独立表与独立保留策略，不在本单范围 |
| 日志采集 | stdout 单行 JSON | 采集侧按 `logger` / `level` / `status` 建索引，无需解析自定义格式 |

## 9. 证据索引

| 文件 | 内容 | 生成方式 |
| --- | --- | --- |
| `evidence/tests.txt` | 全部用例输出（76 passed） | `python -m pytest` |
| `evidence/bench-redaction.txt` | 脱敏基准 p50 / p95 / p99 与吞吐 | `python benchmarks/bench_redaction.py` |
| `evidence/local-run.txt` | 本地真 uvicorn 的完整 stdout（12 行、6 行 app.access） | `python scripts/local_smoke.py --out evidence/local-run.txt` |
| `evidence/container-logs.txt` | **容器日志原件**：`docker logs` 抓下来、经 `verify_logs.py` 断言 PASS | CI job `container-logs` 的 artifact，未经改动 |
| `evidence/ci-run.txt` | 该次 Actions 运行的 id / URL / 结论 / pytest 汇总 / 基准输出 | `gh run view` + artifact 回填 |
