"""验收 ②：嵌套 dict 与 list 里的敏感键同样替换为 [REDACTED]。"""

from __future__ import annotations

import json

from app.core.redaction import CYCLE_PLACEHOLDER, DEPTH_LIMIT_PLACEHOLDER, redact_structure
from app.core.redaction_rules import REDACTED

PASSWORD = "Pa55w0rd-For-Test-Only"


def test_nested_dict_and_list_sensitive_keys() -> None:
    """三层结构：dict → list → dict，深层敏感键必须命中。"""
    payload = {
        "member": {
            "profile": {"nickname": "member-a", "password": PASSWORD},
            "contacts": [
                {"type": "mobile", "value": "13800138000"},
                {"type": "mail", "value": "zhang.san@example.com", "token": "tok-1"},
            ],
        },
        "audit": [{"actor": {"secret": "s3cr3t"}}],
    }

    out = redact_structure(payload)
    text = json.dumps(out, ensure_ascii=False)

    assert PASSWORD not in text
    assert "tok-1" not in text
    assert "s3cr3t" not in text
    assert struct_get(out, ["member", "profile", "password"]) == REDACTED
    assert struct_get(out, ["member", "contacts", 1, "token"]) == REDACTED
    assert struct_get(out, ["audit", 0, "actor", "secret"]) == REDACTED
    # 非敏感键保留，且值级规则照常生效
    assert struct_get(out, ["member", "profile", "nickname"]) == "member-a"
    assert struct_get(out, ["member", "contacts", 0, "value"]) == "138****8000"


def test_sensitive_key_inside_tuple_and_set() -> None:
    out = redact_structure({"pair": ({"password": PASSWORD},)})
    assert PASSWORD not in json.dumps(out, ensure_ascii=False)


def test_cycle_is_cut_off() -> None:
    """自引用结构不能把日志路径拖死，遇到环直接替换占位符。"""
    payload: dict = {"name": "loop"}
    payload["self"] = payload
    out = redact_structure(payload)
    assert out["self"] == CYCLE_PLACEHOLDER


def test_depth_limit_is_enforced() -> None:
    deep: dict = {"password": PASSWORD}
    node = deep
    for _ in range(20):
        node["child"] = {}
        node = node["child"]
    out = redact_structure(deep)
    text = json.dumps(out, ensure_ascii=False)
    assert PASSWORD not in text
    assert DEPTH_LIMIT_PLACEHOLDER in text


def test_list_of_scalars_is_masked_in_place() -> None:
    out = redact_structure({"mobiles": ["13800138000", "13900139000"]})
    assert out["mobiles"] == ["138****8000", "139****9000"]


def struct_get(node, path):
    """按路径取值，路径元素可为 dict 键或 list 下标。"""
    cur = node
    for step in path:
        cur = cur[step]
    return cur
