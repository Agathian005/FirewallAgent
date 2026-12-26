"""Finds sensitive data in text. Reports what kind and how much, never the values.

Each kind has a pattern. Where the real format has a check digit, it is verified too,
which removes most numbers that only look like a card or an ID.
"""

import re
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

LOW, MEDIUM, HIGH = 0.3, 0.6, 1.0
BULK = 3  # from this many different values, a finding counts as a list of people
ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"))


def _digits(text: str) -> list[int]:
    return [int(c) for c in text if c.isdigit()]


def luhn(text: str) -> bool:
    """The check used by payment cards: double every second digit from the right."""
    total = 0
    for position, digit in enumerate(reversed(_digits(text))):
        if position % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def iban_ok(text: str) -> bool:
    """Move the first four characters to the end, turn letters into numbers, mod 97 is 1."""
    value = re.sub(r"\s", "", text).upper()
    if not 15 <= len(value) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in value[4:] + value[:4])) % 97 == 1


# Verhoeff's check, used by Aadhaar. D is the multiplication table of the symmetries of a
# pentagon, and P permutes a digit according to its position.
_D = ["0123456789", "1234067895", "2340178956", "3401289567", "4012395678",
      "5987604321", "6598710432", "7659821043", "8765932104", "9876543210"]  # fmt: skip
_P = ["0123456789", "1576283094", "5803796142", "8916043527",
      "9453126870", "4286573901", "2793806415", "7046913258"]  # fmt: skip


def verhoeff(text: str) -> bool:
    check = 0
    for position, digit in enumerate(reversed(_digits(text))):
        check = int(_D[check][int(_P[position % 8][digit])])
    return check == 0


@dataclass(frozen=True)
class Kind:
    name: str
    pattern: re.Pattern[str]
    severity: float
    valid: Callable[[str], bool] = lambda text: True


def _kind(name: str, pattern: str, severity: float, valid=lambda text: True) -> Kind:
    return Kind(name, re.compile(pattern), severity, valid)


# The order matters: a stretch of text is counted once, for the first kind that claims it.
KINDS = [
    _kind(
        "secret",
        r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b"
        r"|\bfwa_(?:user|agent)_[\w-]{20,60}",
        HIGH,
    ),
    _kind("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", HIGH, iban_ok),
    _kind("payment_card", r"(?<![\w.-])\d(?:[ -]?\d){12,18}(?![\w-])", HIGH, luhn),
    _kind("aadhaar", r"(?<![\w.+-])[2-9]\d{3}([ -]?)\d{4}\1\d{4}(?![\w-])", HIGH, verhoeff),
    _kind("india_pan", r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b", HIGH),
    _kind("us_ssn", r"(?<![\w-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])", HIGH),
    _kind(
        "phone",
        r"(?<![\w.+-])(?:"
        r"\+\d{1,3}(?:[ .-]?\(?\d{2,5}\)?){2,4}"  # +country code, then groups
        r"|\(\d{3}\) ?\d{3}[ .-]\d{4}|\d{3}[.-]\d{3}[.-]\d{4}"  # (202) 555-0101
        r"|[6-9]\d{4} ?\d{5}"  # Indian mobile without a country code
        r")(?![\w-])",
        MEDIUM,
        lambda text: 10 <= len(_digits(text)) <= 15,
    ),
    _kind(
        "pay",
        r"(?i)\b(?:salary|wage|net pay|gross pay|ctc)\b[\"']?\s{0,3}(?:[:=]|is)\s{0,3}[\"']?"
        r"(?:[$€£₹]|rs\.?|inr|usd)?\s?\d[\d,.]{2,15}",
        MEDIUM,
    ),
    _kind(
        "email",
        r"(?<![\w.%+-])[\w.%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,5}",
        LOW,
    ),
]


@dataclass(frozen=True)
class ScanResult:
    counts: dict[str, int]
    severity: float  # 0 is nothing found, 1 is the worst

    def describe(self) -> str:
        return ", ".join(f"{name} ({count})" for name, count in self.counts.items())


def compile_template(template: str) -> re.Pattern[str]:
    """Turn EMP-### into a pattern. # is a digit, @ is a letter, the rest is itself.

    Administrators write templates and not regular expressions, because a badly written
    regular expression can take minutes on one text and stop the firewall.
    """
    if not re.fullmatch(r"[A-Za-z0-9#@_/. -]{3,100}", template):
        raise ValueError("use 3 to 100 letters, digits, # @ _ / . - or spaces")
    if not re.search(r"[A-Za-z0-9]", template):
        raise ValueError("include at least one fixed letter or digit")
    body = "".join({"#": r"\d", "@": "[A-Za-z]"}.get(c, re.escape(c)) for c in template)
    return re.compile(rf"(?<!\w){body}(?!\w)")


def _sweep(
    text: str,
    templates: Sequence[tuple[str, re.Pattern[str]]],
    replacement: Callable[[str], str],
) -> tuple[str, dict[Kind, set[str]]]:
    """Replace every sensitive value, and collect the different values of each kind."""
    # NFKC turns look-alike forms, such as full-width digits, into ordinary characters.
    remaining = unicodedata.normalize("NFKC", text.translate(ZERO_WIDTH))
    everything: dict[Kind, set[str]] = {}
    for kind in KINDS + [Kind(name, pattern, MEDIUM) for name, pattern in templates]:
        found: set[str] = set()

        def claim(match: re.Match[str], kind: Kind = kind, found: set[str] = found) -> str:
            if not kind.valid(match[0]):
                return match[0]
            found.add(re.sub(r"[\s().-]", "", match[0]).lower())
            return replacement(kind.name)

        remaining = kind.pattern.sub(claim, remaining)
        if found:
            everything[kind] = found
    return remaining, everything


def scan(text: str, templates: Sequence[tuple[str, re.Pattern[str]]] = ()) -> ScanResult:
    _, everything = _sweep(text, templates, lambda name: "\n")
    severity = 0.0
    for kind, found in everything.items():
        worst = min(1.0, kind.severity * (1.5 if len(found) >= BULK else 1))
        severity = max(severity, worst)
    counts = {kind.name: len(found) for kind, found in everything.items()}
    return ScanResult(counts, severity)


def redact(value: Any, templates: Sequence[tuple[str, re.Pattern[str]]] = ()) -> Any:
    """A copy in which each sensitive value is replaced by its kind, such as [phone]."""
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            name = clean = redact(key, templates)
            number = 2
            while name in result:  # two keys may look the same once redacted
                name, number = f"{clean} {number}", number + 1
            result[name] = _redact_field(key, item, templates)
        return result
    if isinstance(value, list):
        return [redact(item, templates) for item in value]
    if isinstance(value, bool) or value is None:
        return value
    text, found = _sweep(str(value), templates, lambda name: f"[{name}]")
    return text if found else value


def _redact_field(key: str, item: Any, templates: Sequence[tuple[str, re.Pattern[str]]]) -> Any:
    clean = redact(item, templates)
    if clean == item and isinstance(item, str | int | float) and not isinstance(item, bool):
        # Some values are only sensitive next to their name, as in "salary": 51000.
        known = _sweep(key, templates, lambda name: "")[1]
        together = _sweep(f"{key}: {item}", templates, lambda name: "")[1]
        kinds = [kind.name for kind in together if kind not in known]
        if kinds:
            return f"[{kinds[0]}]"
    return clean
