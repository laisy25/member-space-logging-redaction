"""端到端：一次真实请求从中间件到 JSON 行落盘，明文不得出现。

与 `test_redaction_*` 的区别：那些是脱敏函数的单元测试；这一条走完整链路
（中间件 → RedactionFilter → JsonFormatter → stdout 行文本），对「落盘那一行」
做断言，避免单元测试绿而链路漏。
"""

from __future__ import annotations

import json

from app.core.redaction_rules import SENSITIVE_KEYS
from conftest import access_lines

PHONE = "13800138000"
ID_CARD = "11010119900307777X"
EMAIL = "zhang.san@example.com"
BANK_CARD = "6222021234567890123"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZW1iZXItYSJ9.c2lnbmF0dXJlLXZhbHVl"
PASSWORD = "Pa55w0rd-For-Test-Only"

WHITELIST = "/api/v1/members"

# 12 个敏感键一次性铺在顶层，值各不相同，便于逐键断言
PAYLOAD: dict = {key: f"plain-{key}-value" for key in SENSITIVE_KEYS}
PAYLOAD.update(
    {
        "nickname": "member-a",
        # 非敏感键承载自由文本，检验值级规则（不是键名规则）在链路上也生效
        "remark": f"手机 {PHONE}，身份证 {ID_CARD}，邮箱 {EMAIL}，卡号 {BANK_CARD}，令牌 {JWT}",
        "contact": {"mobile": PHONE, "mail": EMAIL, "cards": [{"no": BANK_CARD}]},
        # 口令靠键名规则（`password`），没有形状可猜——边界见下一个用例
        "session": {"token": JWT, "password": PASSWORD},
    }
)


def test_access_log_line_has_no_plaintext_for_every_rule(build_client) -> None:
    client, buf = build_client(WHITELIST)
    assert client.post("/api/v1/members", json=PAYLOAD).status_code == 201

    raw = buf.getvalue()
    row = access_lines(buf)[-1]
    body = row["req_body"]

    # 12 个敏感键：键名规则，值整体替换
    for key in SENSITIVE_KEYS:
        assert body[key] == "[REDACTED]", f"{key} 未被键名规则替换"

    # 5 类值 + 口令原文：整行文本里一个都不能有
    for plain in (PHONE, ID_CARD, EMAIL, BANK_CARD, JWT, PASSWORD):
        assert plain not in raw, f"明文 {plain} 出现在日志行里"

    # 掩码形状与占位符确实出现（防止「全部删空」这种假脱敏）
    for marker in ("[REDACTED]", "[JWT]", "138****8000", "z***@example.com", "*" * 15 + "0123"):
        assert marker in raw, f"缺少脱敏结果 {marker}"

    # 每一行都是合法 JSON，且没有多行粘连
    for line in raw.splitlines():
        json.loads(line)


def test_free_text_password_without_sensitive_key_is_not_guessed() -> None:
    """明确的边界：口令没有形状特征，只能靠键名规则。

    「密码是 xxxx」这种自由文本不会被当口令抹掉（也不该被抹——否则自由文本
    会被大面积误伤）。README 第 4 章与此处一致：口令类只走键名规则。
    """
    from app.core.redaction import redact_text

    free_text = f"客服备注：密码是 {PASSWORD}"
    assert PASSWORD in redact_text(free_text)
    # 同一段文本里带形状的值仍然会被处理
    masked = redact_text(f"客服备注：密码是 {PASSWORD}，回拨 {PHONE}")
    assert PHONE not in masked
    assert "138****8000" in masked
