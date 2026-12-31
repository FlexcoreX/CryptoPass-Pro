"""
parser.py — обработка текстовых запросов пользователя (парсер «умного режима»).

Запрос в свободной форме, например:
    «Для банка, 20 символов, без спецсимволов»
    «Максимальная защита для Wi-Fi»
    «Пин-код из 6 цифр»
превращается в QueryResult с явными параметрами генерации.

Реализация — детерминированные эвристики на регулярных выражениях,
поддерживающие русские и английские ключевые слова, плюс готовые пресеты.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

# Допустимые границы длины (совпадают с ядром).
MIN_LENGTH: Final[int] = 1
MAX_LENGTH: Final[int] = 128
DIGITS_ONLY_MIN: Final[int] = 4   # для PIN разрешаем короткие цифровые коды


class QueryParseError(ValueError):
    """Пустой или неразборчивый запрос."""


# ---------------------------------------------------------------------------
# Регулярные выражения правил
# ---------------------------------------------------------------------------
_RE_LENGTH = re.compile(r"\b(\d{1,3})\b")
_RE_PHRASE_MODE = re.compile(
    r"парольн(?:ую|ой|ая)?\s*фраз|pass\s?phrase|"
    r"фраз?[ауые]?\s+из\s+\d+\s*слов"
)
_RE_WORD_COUNT = re.compile(r"(\d)\s*(?:слов|words?)")

_RE_PIN = re.compile(r"\bпин\b|пин-код|-пин|\bpin\b")

_RE_PHONETIC = re.compile(
    r"произнос\w*|фонет\w*|читаем(?:ый|ая)?|pronounce\w*|phonetic|"
    r"легко\s*(?:сказать|произнест\w*|запомнить)"
)

_RE_ONLY_DIGITS = re.compile(r"только\s*цифр|\b\d{1,3}\s+цифр|состоящ\w*\s+из\s+цифр|цифров")
_RE_ONLY_LETTERS = re.compile(r"только\s*букв|без\s*цифр\w*\s*и\s*(?:спец|символов)")

_RE_NEG_SPECIAL = re.compile(
    r"без\s*(?:спецсимвол\w*|спец\s*символ\w*|символов|знаков)|"
    r"не\s*нужн\w*\s*(?:спецсимвол\w*|знак\w*|символы)"
)
_RE_NEG_DIGITS = re.compile(r"без\s*цифр|не\s*нужн\w*\s*цифр")
_RE_NEG_LETTERS = re.compile(r"без\s*букв")

_RE_POS_LETTERS = re.compile(r"букв|letters?|alpha")
_RE_POS_DIGITS = re.compile(r"цифр|digits?|number|числ")
_RE_POS_SPECIAL = re.compile(r"спецсимвол\w*|спец\s*символ|special|symbol|с\s*символами")

_RE_AMBIGUOUS_ON = re.compile(r"неоднознач\w*|похож\w*|путающ\w*|ambigu")


@dataclass
class QueryResult:
    """Результат разбора запроса: параметры для генератора."""

    mode: str = "password"                 # "password" | "passphrase"
    length: int | None = None
    upper: bool = True
    lower: bool = True
    digits: bool = True
    special: bool = True
    exclude_ambiguous: bool = False
    # Для passphrase
    pass_words: int = 4
    separator: str = "-"
    case: str = "capitalize"
    add_digit: bool = True
    add_symbol: bool = False
    description: str = ""


# ---------------------------------------------------------------------------
# Пресеты
# ---------------------------------------------------------------------------
def _preset_pin() -> QueryResult:
    return QueryResult(
        mode="password", length=6,
        upper=False, lower=False, digits=True, special=False,
        description="Пин-код: 6 цифр",
    )


def _preset_bank() -> QueryResult:
    return QueryResult(
        mode="password", length=20,
        upper=True, lower=True, digits=True, special=False,
        exclude_ambiguous=True,
        description="Банк: 20 символов, буквы + цифры, без неоднозначных",
    )


def _preset_wifi() -> QueryResult:
    return QueryResult(
        mode="password", length=32,
        upper=True, lower=True, digits=True, special=True,
        description="Wi-Fi: 32 символа, все классы символов",
    )


def _preset_mail() -> QueryResult:
    return QueryResult(
        mode="password", length=20,
        upper=True, lower=True, digits=True, special=True,
        description="Почта: 20 символов, все классы",
    )


def _preset_social() -> QueryResult:
    return QueryResult(
        mode="password", length=16,
        upper=True, lower=True, digits=True, special=True,
        description="Соцсети: 16 символов, все классы",
    )


def _preset_master() -> QueryResult:
    return QueryResult(
        mode="password", length=40,
        upper=True, lower=True, digits=True, special=True,
        description="Мастер-пароль: 40 символов, все классы",
    )


def _preset_general() -> QueryResult:
    return QueryResult(
        mode="password", length=16,
        upper=True, lower=True, digits=True, special=True,
        description="Универсальный: 16 символов, все классы",
    )


def _preset_phrase() -> QueryResult:
    return QueryResult(
        mode="passphrase", pass_words=4,
        description="Парольная фраза из 4 слов",
    )


def _detect_preset(text: str) -> QueryResult:
    """Подбирает базовый пресет по ключевым словам запроса."""
    if _RE_PIN.search(text):
        return _preset_pin()
    if re.search(r"банк|bank|финанс\w*|invest", text):
        return _preset_bank()
    if re.search(r"wi-?fi|wifi|роутер|маршрут\w*|fritz|router|беспроводн", text):
        return _preset_wifi()
    if re.search(r"почт\w*|mail|e-?mail|email", text):
        return _preset_mail()
    if re.search(r"соцсет\w*|соц\s*сет\w*|social|инстаграм|инста\b|телеграм|"
                 r"whatsapp|вотсап|фейсбук|вконтакт\w*|facebook|vk\b|\bвк\b", text):
        return _preset_social()
    if re.search(r"мастер|master|менеджер\s+парол\w*", text):
        return _preset_master()
    return _preset_general()


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------
def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower().replace("ё", "е")).strip()


def _clamp(value: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, value))


def _describe(result: QueryResult) -> str:
    """Собирает понятное описание из итоговых параметров."""
    if result.mode == "passphrase":
        return f"Парольная фраза: {result.pass_words} слов(а)"
    if result.mode == "phonetic":
        return f"Произносимый пароль: длина {result.length or 12}"
    parts: list[str] = []
    if result.length:
        parts.append(f"длина {result.length}")
    classes: list[str] = []
    if result.upper:
        classes.append("A-Z")
    if result.lower:
        classes.append("a-z")
    if result.digits:
        classes.append("0-9")
    if result.special:
        classes.append("спецсимволы")
    parts.append(" + ".join(classes) if classes else "не выбраны наборы!")
    if result.exclude_ambiguous:
        parts.append("без неоднозначных 0/O/l/1/I")
    return " • ".join(parts)


# ---------------------------------------------------------------------------
# Основной парсер
# ---------------------------------------------------------------------------
def parse_query(text: str) -> QueryResult:
    """Превращает свободный текстовый запрос в QueryResult."""
    t = _normalize(text)
    if not t:
        raise QueryParseError("Запрос пуст.")

    # 1) Режим парольной фразы.
    if _RE_PHRASE_MODE.search(t):
        m = _RE_WORD_COUNT.search(t)
        words = int(m.group(1)) if m else 4
        result = QueryResult(mode="passphrase", pass_words=_clamp(words, 3, 8))
        result.description = _describe(result)
        return result

    # 1.5) Режим произносимого (фонитического) пароля.
    if _RE_PHONETIC.search(t):
        result = QueryResult(mode="phonetic", length=14)
        if m := _RE_LENGTH.search(t):
            result.length = _clamp(int(m.group(1)), 8, MAX_LENGTH)
        result.description = _describe(result)
        return result

    # 2) Базовый пресет (или универсальный).
    result = _detect_preset(t)

    # 3) Длина из текста (приоритет над значением пресета).
    if m := _RE_LENGTH.search(t):
        raw = int(m.group(1))
        is_pin = bool(_RE_PIN.search(t)) or bool(_RE_ONLY_DIGITS.search(t))
        lo = DIGITS_ONLY_MIN if is_pin else 8
        result.length = _clamp(raw, lo, MAX_LENGTH)

    # 4) Негативные правила («без …»).
    if _RE_NEG_SPECIAL.search(t):
        result.special = False
    if _RE_NEG_DIGITS.search(t):
        result.digits = False
    if _RE_NEG_LETTERS.search(t):
        result.upper = result.lower = False

    # 5) Явные директивы «только …».
    if _RE_ONLY_DIGITS.search(t):
        result.upper = result.lower = result.special = False
        result.digits = True
    if _RE_ONLY_LETTERS.search(t):
        result.digits = result.special = False
        result.upper = result.lower = True

    # 6) Позитивные правила: явно запрошенные классы включаются.
    if _RE_POS_LETTERS.search(t) and not _RE_ONLY_DIGITS.search(t):
        result.upper = result.lower = True
    if (_RE_POS_DIGITS.search(t)
            and not _RE_ONLY_LETTERS.search(t)
            and not _RE_NEG_DIGITS.search(t)):
        result.digits = True
    if _RE_POS_SPECIAL.search(t) and not _RE_NEG_SPECIAL.search(t):
        result.special = True

    # 7) Фильтр неоднозначных символов.
    if _RE_AMBIGUOUS_ON.search(t):
        result.exclude_ambiguous = True

    # 8) Финальное описание.
    result.description = _describe(result)
    return result


# ---------------------------------------------------------------------------
# Готовые варианты выбора для UI
# ---------------------------------------------------------------------------
PRESET_CHOICES: Final[list[str]] = [
    "Пресет: Пин-код (6 цифр)",
    "Пресет: Банк (20 символов)",
    "Пресет: Wi-Fi (32 символа, всё)",
    "Пресет: Почта (20 символов)",
    "Пресет: Соцсети (16 символов)",
    "Пресет: Мастер-пароль (40 символов)",
    "Пресет: Парольная фраза (4 слова)",
    "✍️ Написать свой запрос...",
]

_PRESET_BY_CHOICE: Final[dict[str, QueryResult]] = {
    "Пресет: Пин-код (6 цифр)": _preset_pin(),
    "Пресет: Банк (20 символов)": _preset_bank(),
    "Пресет: Wi-Fi (32 символа, всё)": _preset_wifi(),
    "Пресет: Почта (20 символов)": _preset_mail(),
    "Пресет: Соцсети (16 символов)": _preset_social(),
    "Пресет: Мастер-пароль (40 символов)": _preset_master(),
    "Пресет: Парольная фраза (4 слова)": _preset_phrase(),
}


def result_for_preset_choice(choice: str) -> QueryResult:
    """Возвращает QueryResult для выбранного пункта меню пресетов."""
    return _PRESET_BY_CHOICE.get(choice, _preset_general())

