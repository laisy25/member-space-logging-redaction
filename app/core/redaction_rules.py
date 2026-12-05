"""脱敏规则表：敏感键名、值规则、请求/响应体白名单的唯一事实来源。

规则与引擎分离，评审只需改这里就能调整策略，不必读引擎代码。
所有表都可以被环境变量覆盖（部署期调整，不改代码）：

    LOG_REDACT_EXTRA_KEYS   逗号分隔，追加的敏感键名
    LOG_BODY_WHITELIST      逗号分隔，允许记录请求/响应体的路由

默认白名单为空：请求体与响应体默认不记录（对齐工单要求）。
"""

from __future__ import annotations

import os

# 值被整体替换后的占位符
REDACTED = "[REDACTED]"
JWT_PLACEHOLDER = "[JWT]"

# ---------------------------------------------------------------- 规则 ① 键名
# 工单点名的 12 个键名。命中后值整体替换为 [REDACTED]，不再做值级处理。
SENSITIVE_KEYS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "totp",
    "otp_code",
    "id_card",
    "bank_card",
)

# 复合键名（user_password / x-authorization / bank_card_number）按 _ 和 - 切段后
# 命中下面任一段即视为敏感键，避免只认整名而漏掉最常见的前后缀写法。
SENSITIVE_SEGMENTS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "totp",
    "otp",
    "id_card",
    "bank_card",
)

# 本身带下划线的复合名，切段后会被拆散（bank_card_number → bank/card/number），
# 所以再按子串补一次；只在键名里出现完整复合名时命中。
SENSITIVE_COMPOUND_KEYS: tuple[str, ...] = (
    "id_card",
    "idcard",
    "bank_card",
    "bankcard",
    "otp_code",
    "otpcode",
    "access_token",
    "refresh_token",
)

# ---------------------------------------------------------------- 规则 ② 值
# 顺序有意义：JWT 先（最长且带点号），其次邮箱，再身份证（18 位）、
# 银行卡（16-19 位）、手机号（11 位）。身份证先于银行卡，避免 18 位被
# 银行卡规则切成「保留后 4 位」而不是「保留首尾各 1 位」。
VALUE_RULE_ORDER: tuple[str, ...] = (
    "jwt",
    "email",
    "id_card",
    "bank_card",
    "mobile",
)

# 递归深度上限；超过后整段替换为 [DEPTH-LIMIT]，防止病态嵌套拖垮日志路径。
MAX_DEPTH = 8

# 单个请求体/响应体最多保留的字节数，超出只记录长度。
MAX_BODY_BYTES = 4096


def _split_env(name: str) -> tuple[str, ...]:
    raw = os.getenv(name, "")
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def extra_sensitive_keys() -> tuple[str, ...]:
    """部署期追加的敏感键名（LOG_REDACT_EXTRA_KEYS）。"""
    return _split_env("LOG_REDACT_EXTRA_KEYS")


def sensitive_key_set() -> frozenset[str]:
    """整名命中的敏感键集合（内置 12 个 + 环境变量追加）。"""
    return frozenset(SENSITIVE_KEYS) | frozenset(k.lower() for k in extra_sensitive_keys())


def sensitive_segment_set() -> frozenset[str]:
    """复合键名切段后参与比对的片段集合。"""
    return frozenset(SENSITIVE_SEGMENTS)


def body_whitelist() -> frozenset[str]:
    """允许记录请求体/响应体的路由（LOG_BODY_WHITELIST，默认空）。"""
    return frozenset(_split_env("LOG_BODY_WHITELIST"))
