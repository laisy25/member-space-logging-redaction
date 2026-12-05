"""验收 ①（值部分）：手机号、身份证号、邮箱、JWT、银行卡号的掩码形状。"""

from __future__ import annotations

import pytest

from app.core.redaction import redact_structure, redact_text

PHONE = "13800138000"
ID_CARD = "11010119900307777X"
EMAIL = "zhang.san@example.com"
BANK_CARD = "6222021234567890123"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZW1iZXItYSJ9.c2lnbmF0dXJlLXZhbHVl"


def test_mobile_keeps_first_three_and_last_four() -> None:
    assert redact_text(PHONE) == "138****8000"


def test_id_card_keeps_first_and_last_character() -> None:
    masked = redact_text(ID_CARD)
    assert masked == "1" + "*" * 16 + "X"
    assert masked[0] == ID_CARD[0] and masked[-1] == ID_CARD[-1]


def test_email_keeps_first_character_and_domain() -> None:
    assert redact_text(EMAIL) == "z***@example.com"


def test_jwt_is_replaced_as_a_whole() -> None:
    assert redact_text(JWT) == "[JWT]"
    assert redact_text(f"Bearer {JWT}") == "Bearer [JWT]"


def test_bank_card_keeps_last_four() -> None:
    masked = redact_text(BANK_CARD)
    assert masked == "*" * 15 + "0123"
    # 16 位卡同样只保留后 4 位
    assert redact_text("6222021234567890") == "*" * 12 + "7890"


def test_id_card_takes_precedence_over_bank_card_rule() -> None:
    """18 位纯数字按身份证处理（首尾各留 1 位），不被 16–19 位银行卡规则抢走。

    两条规则的正则都匹配 18 位数字，顺序写死为身份证在前（`VALUE_RULE_ORDER`），
    这条用例把优先级钉住，防止以后调序时静默改变掩码形状。
    """
    eighteen_digits = "110101199003077771"
    masked = redact_text(eighteen_digits)
    assert masked == "1" + "*" * 16 + "1"
    assert masked[-4:] != "7771", "被银行卡规则抢先处理了（只保留后 4 位）"


@pytest.mark.parametrize(
    "value",
    [
        "ORDER-20261206-0001",           # 含字母的订单号
        "202612060001",                  # 12 位纯数字，低于银行卡下限
        "9d1b0f7e-0000-4000-8000-000000000000",  # UUID
        "trace/abc123",
    ],
)
def test_non_pii_numbers_are_not_over_redacted(value: str) -> None:
    """反向用例：不该被银行卡规则误伤（订单号、短数字、UUID 原样保留）。"""
    assert redact_text(value) == value


def test_long_digit_run_keeps_only_last_four() -> None:
    """16-19 位数字一律按银行卡处理：宁可多遮，也不能把 19 位订单号当明文留下。"""
    order_like = "1234567890123456789"
    masked = redact_text(order_like)
    assert masked == "*" * 15 + "6789"
    assert order_like not in masked


def test_pii_values_are_masked() -> None:
    """验收 ①：一段混排文本里 5 类值全部脱敏，原文一个都不留。"""
    text = (
        f"会员手机 {PHONE}，身份证 {ID_CARD}，邮箱 {EMAIL}，"
        f"银行卡 {BANK_CARD}，令牌 {JWT}"
    )
    out = redact_text(text)
    for raw in (PHONE, ID_CARD, EMAIL, BANK_CARD, JWT):
        assert raw not in out
    assert "138****8000" in out
    assert "z***@example.com" in out
    assert "*" * 15 + "0123" in out
    assert "[JWT]" in out


def test_redaction_is_idempotent() -> None:
    """二次脱敏不能把已经是掩码的文本再改一遍（否则日志比对会失真）。"""
    once = redact_text(f"{PHONE} {ID_CARD} {EMAIL} {BANK_CARD} {JWT}")
    assert redact_text(once) == once


def test_plain_text_is_returned_unchanged() -> None:
    """快路径：无数字、无 @、无 JWT 前缀时原样返回。"""
    assert redact_text("member.created") == "member.created"
    assert redact_text("") == ""


@pytest.mark.parametrize(
    "value",
    [
        {"remark": f"手机 {PHONE}"},
        {"note": f"token {JWT}"},
        {"contact": {"mail": EMAIL}},
    ],
)
def test_values_inside_structures_are_masked(value: dict) -> None:
    out = redact_structure(value)
    assert PHONE not in str(out)
    assert JWT not in str(out)
    assert EMAIL not in str(out)
