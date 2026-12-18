"""Masking strategies and rule application."""
from __future__ import annotations

import hashlib

from .detector import TYPE_LABEL

DEFAULT_SALT = "datamask"

TYPE_STRATEGIES = {"phone", "idcard", "email", "bankcard", "name"}
RULE_STRATEGIES = {"keep", "drop", "mask", "hash"} | TYPE_STRATEGIES


def mask_phone(value: str) -> str:
    v = value.strip()
    if len(v) < 7:
        return "*" * len(v)
    return v[:3] + "*" * (len(v) - 7) + v[-4:]


def mask_idcard(value: str) -> str:
    v = value.strip()
    if len(v) < 10:
        return "*" * len(v)
    return v[:6] + "*" * (len(v) - 10) + v[-4:]


def mask_email(value: str) -> str:
    v = value.strip()
    local, sep, domain = v.partition("@")
    if not sep:
        return "***"
    return (local[:1] or "*") + "***@" + domain


def mask_bankcard(value: str) -> str:
    digits = value.strip().replace(" ", "").replace("-", "")
    if len(digits) <= 4:
        return "*" * len(digits)
    return "*" * (len(digits) - 4) + digits[-4:]


def mask_name(value: str) -> str:
    v = value.strip()
    if len(v) <= 1:
        return "*" if v else ""
    return v[0] + "*" * (len(v) - 1)


def hash_value(value: str, salt: str = DEFAULT_SALT) -> str:
    """Deterministic pseudonym: same input -> same token, so rows stay joinable."""
    digest = hashlib.sha256(f"{salt}:{value.strip()}".encode("utf-8")).hexdigest()
    return "h_" + digest[:16]


MASKERS = {
    "phone": mask_phone,
    "idcard": mask_idcard,
    "email": mask_email,
    "bankcard": mask_bankcard,
    "name": mask_name,
}


def resolve_strategy(column: str, rule: str | None, detected: dict[str, dict]) -> tuple[str, str | None]:
    """Return (action, pii_type). action in keep/drop/mask/hash."""
    pii_type = detected.get(column, {}).get("type")
    if rule is None:
        return ("mask", pii_type) if pii_type else ("keep", None)
    rule = rule.strip().lower()
    if rule not in RULE_STRATEGIES:
        raise ValueError(f"未知规则 '{rule}'（列 {column}），可选：{', '.join(sorted(RULE_STRATEGIES))}")
    if rule in TYPE_STRATEGIES:
        return "mask", rule
    if rule == "mask":
        return ("mask", pii_type) if pii_type else ("keep", None)
    return rule, pii_type


def apply_rules(
    headers: list[str],
    rows: list[dict[str, str]],
    detected: dict[str, dict],
    rules: dict[str, str] | None = None,
    salt: str = DEFAULT_SALT,
) -> tuple[list[str], list[dict[str, str]], dict[str, dict]]:
    """Return (new_headers, new_rows, column_stats)."""
    rules = rules or {}
    unknown = [c for c in rules if c not in headers]
    if unknown:
        raise ValueError(f"规则中的列不存在于表头：{', '.join(unknown)}")

    out_headers: list[str] = []
    plans: dict[str, tuple[str, str | None]] = {}
    stats: dict[str, dict] = {}

    for header in headers:
        action, pii_type = resolve_strategy(header, rules.get(header), detected)
        plans[header] = (action, pii_type)
        if action == "drop":
            stats[header] = {
                "action": "drop",
                "pii_type": pii_type,
                "pii_label": TYPE_LABEL.get(pii_type or "", ""),
                "changed": len(rows),
            }
            continue
        out_headers.append(header)
        stats[header] = {
            "action": action,
            "pii_type": pii_type,
            "pii_label": TYPE_LABEL.get(pii_type or "", ""),
            "changed": 0,
        }

    out_rows: list[dict[str, str]] = []
    for row in rows:
        new_row: dict[str, str] = {}
        for header in out_headers:
            action, pii_type = plans[header]
            value = row.get(header, "")
            if action == "keep" or not value.strip():
                new_row[header] = value
                continue
            if action == "hash":
                new_row[header] = hash_value(value, salt)
            else:
                masker = MASKERS[pii_type or "name"]
                new_row[header] = masker(value)
            if new_row[header] != value:
                stats[header]["changed"] += 1
        out_rows.append(new_row)

    return out_headers, out_rows, stats
