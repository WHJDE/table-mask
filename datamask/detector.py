"""PII detectors: phone, Chinese ID card, email, bank card, and name-by-header."""
from __future__ import annotations

import re

PHONE_RE = re.compile(r"^1[3-9]\d{9}$")
ID_RE = re.compile(r"^\d{17}[\dXx]$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
CARD_RE = re.compile(r"^\d{16,19}$")

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"

TYPE_LABEL = {
    "phone": "手机号",
    "idcard": "身份证号",
    "email": "邮箱",
    "bankcard": "银行卡号",
    "name": "姓名",
}

_NAME_HEADERS = {"姓名", "名字", "联系人", "收货人", "客户姓名", "真实姓名", "name", "full_name", "fullname", "contact"}
_NAME_SUFFIXES = ("姓名", "名字", "联系人", "收货人")


def is_phone(value: str) -> bool:
    return bool(PHONE_RE.match(value.strip()))


def is_idcard(value: str) -> bool:
    """18-digit mainland China ID card with GB 11643 checksum."""
    value = value.strip().upper()
    if not ID_RE.match(value):
        return False
    total = sum(int(ch) * w for ch, w in zip(value[:17], _ID_WEIGHTS))
    return _ID_CHECK[total % 11] == value[-1]


def is_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value.strip()))


def luhn(number: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(number)):
        digit = int(ch)
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def is_bankcard(value: str) -> bool:
    digits = value.strip().replace(" ", "").replace("-", "")
    if not CARD_RE.match(digits) or is_idcard(digits):
        return False
    return luhn(digits)


def classify_value(value: str) -> str | None:
    """Return the PII type of a single cell, checking strong validators first."""
    value = value.strip()
    if not value:
        return None
    if is_email(value):
        return "email"
    if is_idcard(value):
        return "idcard"
    if is_phone(value):
        return "phone"
    if is_bankcard(value):
        return "bankcard"
    return None


def is_name_header(header: str) -> bool:
    h = header.strip().lower()
    return h in _NAME_HEADERS or header.strip().endswith(_NAME_SUFFIXES)


def detect_columns(
    headers: list[str],
    rows: list[dict[str, str]],
    threshold: float = 0.8,
    sample: int = 200,
) -> dict[str, dict]:
    """Detect PII columns by content ratio (>= threshold) or header heuristics.

    Returns {column: {"type", "ratio", "matched", "total", "by"}}.
    """
    detected: dict[str, dict] = {}
    for header in headers:
        values = [r.get(header, "").strip() for r in rows]
        values = [v for v in values if v][:sample]
        if not values:
            continue

        counts: dict[str, int] = {}
        for v in values:
            t = classify_value(v)
            if t:
                counts[t] = counts.get(t, 0) + 1

        best_type, best_ratio = None, 0.0
        for t, c in counts.items():
            ratio = c / len(values)
            if ratio >= threshold and ratio > best_ratio:
                best_type, best_ratio = t, ratio

        if best_type:
            detected[header] = {
                "type": best_type,
                "ratio": round(best_ratio, 3),
                "matched": counts[best_type],
                "total": len(values),
                "by": "content",
            }
        elif is_name_header(header):
            detected[header] = {
                "type": "name",
                "ratio": 1.0,
                "matched": len(values),
                "total": len(values),
                "by": "header",
            }
    return detected
