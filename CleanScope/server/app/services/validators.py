"""校验位与号码形态校验（附录 A FR-04 的“校验位 + 展示脱敏”）。

只做纯函数判断，正则管“像不像”，这里管“是不是”，把 18 位随机数字、
16 位订单号排除在命中之外，减少误报。
"""
from __future__ import annotations

import re

_PHONE = re.compile(r"^1[3-9]\d{9}$")

# GB 11643 身份证校验码表：余数 -> 校验字符
_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"


def phone_ok(value: str) -> bool:
    return bool(_PHONE.match(value))


def id_card_ok(value: str) -> bool:
    """18 位身份证：日期位合法 + ISO 7064:1983 MOD 11-2 校验位一致。"""
    if len(value) != 18 or not value[:17].isdigit():
        return False
    year = int(value[6:10])
    month = int(value[10:12])
    day = int(value[12:14])
    if not (1900 <= year <= 2100 and 1 <= month <= 12 and 1 <= day <= 31):
        return False
    total = sum(int(char) * weight for char, weight in zip(value[:17], _ID_WEIGHTS))
    return value[17].upper() == _ID_CHECK[total % 11]


def luhn_ok(value: str) -> bool:
    """银行卡号：Luhn 校验位。"""
    digits = value.replace(" ", "").replace("-", "")
    if not digits.isdigit() or not 16 <= len(digits) <= 19:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = int(char)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


CHECKERS = {
    "phone": phone_ok,
    "id_card": id_card_ok,
    "bank_card": luhn_ok,
}


def value_ok(category: str, value: str) -> bool:
    """未登记的类别（如自定义密钥规则）不做额外校验。"""
    checker = CHECKERS.get(category)
    return True if checker is None else checker(value)
