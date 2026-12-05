"""脱敏引擎：键名规则 + 值规则，递归处理 dict / list / tuple / set。

在日志记录「序列化之前」执行：由 logging.Filter 调用，所以
Formatter.format() 拿到的已经是脱敏后的结构。

两条不变量（pytest 有断言）：
  1. 幂等：redact_text(redact_text(x)) == redact_text(x)
  2. 递归：嵌套 dict / list 里的敏感键与敏感值同样被处理
"""

from __future__ import annotations

import logging
import re
from typing import Any

from . import redaction_rules as R

DEPTH_LIMIT_PLACEHOLDER = "[DEPTH-LIMIT]"
CYCLE_PLACEHOLDER = "[CYCLE]"

# ------------------------------------------------------------ 值规则正则
# 全部在模块导入时编译一次；单条日志只做 5 次 sub，不进 re.compile 缓存。
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_-])"
)
# 局部部分保留首字符与域名；域名允许带子域。
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+&-])([A-Za-z0-9])([A-Za-z0-9._%+&-]*)@"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)"
)
# 18 位身份证：首 1 位 + 16 个 * + 末 1 位（末位可能是 X）。
_ID_CARD_RE = re.compile(r"(?<!\d)(\d)(\d{16})([\dXx])(?!\d)")
# 16-19 位银行卡：前 12-15 位转 *，只保留后 4 位。
_BANK_CARD_RE = re.compile(r"(?<!\d)(\d{12,15})(\d{4})(?!\d)")
# 11 位手机号：前 3 后 4，中间固定 ****。
_MOBILE_RE = re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)")

_DIGIT_RE = re.compile(r"\d")

# 规则集合在进程启动时固化一次：is_sensitive_key 是热路径（每条日志 × 每个键），
# 不能每次调用都去读环境变量、重建 frozenset。LOG_REDACT_EXTRA_KEYS 只在启动时生效。
_SENSITIVE_KEYS = R.sensitive_key_set()
_SENSITIVE_SEGMENTS = R.sensitive_segment_set()


def _mask_jwt(_m: re.Match[str]) -> str:
    return R.JWT_PLACEHOLDER


def _mask_email(m: re.Match[str]) -> str:
    return f"{m.group(1)}***@{m.group(3)}"


def _mask_id_card(m: re.Match[str]) -> str:
    return m.group(1) + "*" * 16 + m.group(3)


def _mask_bank_card(m: re.Match[str]) -> str:
    return "*" * len(m.group(1)) + m.group(2)


def _mask_mobile(m: re.Match[str]) -> str:
    return m.group(1) + "****" + m.group(2)


def redact_text(text: str) -> str:
    """对单个字符串按值规则脱敏；无候选字符时直接返回，走快路径。"""
    if not text:
        return text
    # 快路径：没有任何数字、没有 @、不含 JWT 前缀 → 5 条规则都不可能命中。
    if "@" not in text and "eyJ" not in text and _DIGIT_RE.search(text) is None:
        return text
    out = _JWT_RE.sub(_mask_jwt, text)
    out = _EMAIL_RE.sub(_mask_email, out)
    out = _ID_CARD_RE.sub(_mask_id_card, out)
    out = _BANK_CARD_RE.sub(_mask_bank_card, out)
    out = _MOBILE_RE.sub(_mask_mobile, out)
    return out


def normalize_key(key: Any) -> str:
    """键名归一：去空白、转小写、- 视同 _。"""
    return str(key).strip().lower().replace("-", "_")


def is_sensitive_key(key: Any) -> bool:
    """整名命中、子串命中复合名、或切段命中，即视为敏感键。"""
    norm = normalize_key(key)
    if not norm:
        return False
    if norm in _SENSITIVE_KEYS:
        return True
    for compound in R.SENSITIVE_COMPOUND_KEYS:
        if compound in norm:
            return True
    for part in norm.split("_"):
        if part and part in _SENSITIVE_SEGMENTS:
            return True
    return False


def redact_structure(value: Any, *, _depth: int = 0, _seen: set[int] | None = None) -> Any:
    """递归脱敏任意结构。容器返回同类型（set 转 list，便于 JSON 序列化）。"""
    if _depth > R.MAX_DEPTH:
        return DEPTH_LIMIT_PLACEHOLDER

    if isinstance(value, str):
        return redact_text(value)

    if isinstance(value, dict):
        if _seen is None:
            _seen = set()
        marker = id(value)
        if marker in _seen:
            return CYCLE_PLACEHOLDER
        _seen.add(marker)
        try:
            out: dict[Any, Any] = {}
            for raw_key, raw_val in value.items():
                if is_sensitive_key(raw_key):
                    out[raw_key] = R.REDACTED
                else:
                    out[raw_key] = redact_structure(raw_val, _depth=_depth + 1, _seen=_seen)
            return out
        finally:
            _seen.discard(marker)

    if isinstance(value, (list, tuple)):
        if _seen is None:
            _seen = set()
        marker = id(value)
        if marker in _seen:
            return CYCLE_PLACEHOLDER
        _seen.add(marker)
        try:
            items = [redact_structure(v, _depth=_depth + 1, _seen=_seen) for v in value]
        finally:
            _seen.discard(marker)
        return tuple(items) if isinstance(value, tuple) else items

    if isinstance(value, (set, frozenset)):
        return [redact_structure(v, _depth=_depth + 1, _seen=_seen) for v in value]

    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"

    return value


# logging.LogRecord 的标准属性，这些不是「业务字段」，不参与键名脱敏。
_RESERVED_FIELDS = frozenset(logging.LogRecord("", 0, "", 0, "", None, None).__dict__) | {
    "message",
    "asctime",
    "taskName",
}


class RedactionFilter(logging.Filter):
    """在序列化之前脱敏一条 LogRecord。

    挂到 Handler 上（而不是某个 logger 上），所以第三方 logger
    （uvicorn、httpx、sqlalchemy）写进来的记录一样会被处理。
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)

        if record.args:
            record.args = redact_structure(record.args)

        for field, value in list(record.__dict__.items()):
            if field in _RESERVED_FIELDS:
                continue
            if is_sensitive_key(field):
                record.__dict__[field] = R.REDACTED
            elif isinstance(value, (str, dict, list, tuple, set, frozenset)):
                record.__dict__[field] = redact_structure(value)

        return True
