"""验收 ①（键名部分）：命中敏感键名的值整体替换为 [REDACTED]。"""

from __future__ import annotations

import pytest

from app.core.redaction import is_sensitive_key, redact_structure
from app.core.redaction_rules import REDACTED, SENSITIVE_KEYS

PLAIN = "plain-value-should-never-survive"


@pytest.mark.parametrize("key", SENSITIVE_KEYS)
def test_all_spec_keys_are_redacted(key: str) -> None:
    """工单点名的 12 个键名，逐个断言值被整体替换。"""
    out = redact_structure({key: PLAIN})
    assert out[key] == REDACTED
    assert PLAIN not in str(out)


@pytest.mark.parametrize(
    "key",
    [
        "Password",
        "PASSWD",
        "Secret-Key",
        "user_password",
        "X-Authorization",
        "refresh_token",
        "id_card_no",
        "bank_card_number",
        "otp_code",
        "Totp",
    ],
)
def test_composite_and_case_variants_are_redacted(key: str) -> None:
    """大写、连字符、前后缀写法同样命中，不能只认整名小写。"""
    assert is_sensitive_key(key) is True
    assert redact_structure({key: PLAIN})[key] == REDACTED


@pytest.mark.parametrize("key", ["nickname", "route", "status", "duration_ms", "member_id"])
def test_ordinary_keys_are_not_redacted(key: str) -> None:
    """普通键名不误伤，否则日志会失去可读性。"""
    assert is_sensitive_key(key) is False
    assert redact_structure({key: PLAIN})[key] == PLAIN
