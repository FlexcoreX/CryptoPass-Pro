"""
analyzer.py — оценка стойкости паролей.

Модель энтропии — консервативная, по размеру угаданного набора символов:

    H = длина_пароля * log2(размер_пула)

Размер пула определяется по классам символов, реально встречающимся
в пароле (A-Z, a-z, 0-9, спецсимволы, пробелы/не-ASCII). Словарные
атаки модель не учитывает; для случайно сгенерированных паролей такой
подход даёт корректную (одну из стандартных) оценку.

Также вычисляется примерное время полного перебора для типовых
сценариев и строится визуальная шкала надёжности.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Final

# Все ASCII-спецсимволы, которые могут встретиться в пароле.
ASCII_SPECIAL: Final[str] = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"

# Сценарии брутфорса: подпись -> число угадываний в секунду.
SCENARIOS: Final[dict[str, float]] = {
    "Онлайн-перебор (1000 паролей/с)": 1e3,
    "Локальный перебор Argon2 (~10^4/с)": 1e4,
    "Локальный перебор MD5/NTLM (~10^10 паролей/с)": 1e10,
}

# Пороги рейтинга по энтропии (бит).
RATING_EXCELLENT: Final[float] = 100.0   # «Взлом невозможен»
RATING_STRONG: Final[float] = 60.0       # «Надёжный»
RATING_WEAK: Final[float] = 40.0         # ниже — «Слабый»

YEAR_SECONDS: Final[float] = 365.25 * 24 * 3600
UNIVERSE_BILLION_YEARS: Final[float] = 100.0  # порог «практически вечность»

_RE_UPPER = re.compile(r"[A-Z]")
_RE_LOWER = re.compile(r"[a-z]")
_RE_DIGIT = re.compile(r"[0-9]")


# ---------------------------------------------------------------------------
# Расчёт энтропии и времени взлома
# ---------------------------------------------------------------------------
def estimate_pool_size(password: str) -> int:
    """Оценивает размер алфавита по классам символов, найденным в пароле."""
    pool = 0
    if _RE_UPPER.search(password):
        pool += 26
    if _RE_LOWER.search(password):
        pool += 26
    if _RE_DIGIT.search(password):
        pool += 10
    if any(ch in ASCII_SPECIAL for ch in password):
        pool += len(ASCII_SPECIAL)  # 33
    if any(ch.isspace() for ch in password):
        pool += 1
    if any(ord(ch) > 127 for ch in password):
        pool += 128  # запас на кириллицу и прочие non-ASCII символы
    return max(pool, 1)


def entropy_bits(password: str, pool_size: int | None = None) -> float:
    """Энтропия пароля в битах (по размеру алфавита)."""
    pool = pool_size if pool_size else estimate_pool_size(password)
    return len(password) * math.log2(max(pool, 2))


def time_to_crack_seconds(entropy: float, guesses_per_second: float) -> float:
    """Примерное время полного перебора при заданной скорости, в секундах."""
    if entropy <= 0 or guesses_per_second <= 0:
        return 0.0
    return (2.0 ** entropy) / guesses_per_second


def humanize_duration(seconds: float) -> str:
    """Переводит секунды в человекопонятную длительность на русском."""
    if seconds <= 0:
        return "невозможно (нет энтропии)"
    if seconds < 1:
        return "< 1 секунды"
    if seconds < 60:
        return f"~{seconds:.0f} сек."
    if seconds < 3600:
        return f"~{seconds / 60:.0f} мин."
    if seconds < 86400:
        return f"~{seconds / 3600:.0f} час."
    if seconds < 2_592_000:  # ~30 дней
        return f"~{seconds / 86_400:.0f} дн."
    if seconds < YEAR_SECONDS:
        return f"~{seconds / 2_592_000:.0f} мес."
    if seconds < 1e9 * YEAR_SECONDS:
        return f"~{seconds / YEAR_SECONDS:,.0f} лет".replace(",", " ")
    if seconds < UNIVERSE_BILLION_YEARS * 1e9 * YEAR_SECONDS:
        return f"~{seconds / (1e9 * YEAR_SECONDS):.1f} млрд лет"
    return "свыше 100 млрд лет (практически вечность)"


# ---------------------------------------------------------------------------
# Рейтинг и отчёт
# ---------------------------------------------------------------------------
def rating_for_entropy(bits: float) -> tuple[str, str, str]:
    """Возвращает (название, цвет rich, иконка)."""
    if bits >= RATING_EXCELLENT:
        return "Взлом невозможен", "bold green", "💎"
    if bits >= RATING_STRONG:
        return "Надёжный", "green", "🛡️"
    if bits >= RATING_WEAK:
        return "Средний", "yellow", "⚡"
    return "Слабый", "red", "⚠️"


@dataclass(frozen=True)
class StrengthReport:
    """Полный отчёт о надёжности пароля."""

    password: str
    length: int
    pool_size: int
    entropy_bits: float
    categories: tuple[str, ...]
    rating: str
    rating_color: str
    rating_icon: str
    progress: float                    # 0..1, для визуальной шкалы
    time_to_crack: dict[str, str] = field(default_factory=dict)

    @property
    def categories_labels(self) -> str:
        return ", ".join(self.categories) if self.categories else "—"

    @property
    def bar(self) -> str:
        """Текстовая шкала надёжности (30 позиций), окрашена по рейтингу."""
        width = 30
        filled = round(self.progress * width)
        blocks = "█" * filled + "░" * (width - filled)
        return f"[{self.rating_color}]{blocks}[/]"


def check_strength(password: str) -> StrengthReport:
    """Собирает полный отчёт о стойкости строки-пароля."""
    pool = estimate_pool_size(password)
    bits = entropy_bits(password, pool)

    categories: list[str] = []
    if _RE_UPPER.search(password):
        categories.append("A-Z")
    if _RE_LOWER.search(password):
        categories.append("a-z")
    if _RE_DIGIT.search(password):
        categories.append("0-9")
    if any(ch in ASCII_SPECIAL for ch in password):
        categories.append("спецсимволы")
    if any(ord(ch) > 127 for ch in password):
        categories.append("unicode")
    if any(ch.isspace() for ch in password):
        categories.append("пробел")

    rating, color, icon = rating_for_entropy(bits)
    times = {
        label: humanize_duration(time_to_crack_seconds(bits, rate))
        for label, rate in SCENARIOS.items()
    }
    progress = min(bits / 128.0, 1.0)

    return StrengthReport(
        password=password,
        length=len(password),
        pool_size=pool,
        entropy_bits=bits,
        categories=tuple(categories),
        rating=rating,
        rating_color=color,
        rating_icon=icon,
        progress=progress,
        time_to_crack=times,
    )


# ---------------------------------------------------------------------------
# Оценка качества и рекомендации
# ---------------------------------------------------------------------------
# Частые/«популярные» пароли — для быстрой дискуссии пользователю.
COMMON_PASSWORDS: Final[frozenset[str]] = frozenset({
    "123456", "password", "123456789", "12345678", "12345", "qwerty",
    "1234567", "111111", "123123", "abc123", "1234567890", "qwerty123",
    "1q2w3e4r", "admin", "letmein", "welcome", "monkey", "dragon",
    "master", "login", "princess", "654321", "sunshine", "iloveyou",
    "trustno1", "zaq12wsx", "000000", "football", "shadow",
})

# Банальные последовательности (в нижнем регистре).
_SEQUENCE_RE = re.compile(r"0123456|1234567|2345678|3456789|qwerty|asdfgh|"
                           r"zxcvbn|йцукен|qwerty123|12345|54321|11111")


def quality_score(password: str) -> float:
    """
    Композитное «качество» пароля в диапазоне 0..100.

    Используется для сортировки вариантов и визуального гейджа.
    Состав: энтропия (45%), длина (15%), разнообразие символов (20%),
    число классов (20%); штрафы за популярные пароли, очевидные
    последовательности и повторяющиеся блоки.
    """
    if not password:
        return 0.0
    report = check_strength(password)
    score = 0.0
    score += min(report.entropy_bits / 128.0, 1.0) * 45.0
    score += min(len(password) / 24.0, 1.0) * 15.0
    score += (len(set(password)) / max(len(password), 1)) * 20.0
    score += (len(report.categories) / 4.0) * 20.0

    lower = password.lower()
    if lower in COMMON_PASSWORDS:
        score = min(score, 12.0)          # катим в самый низ
    if _SEQUENCE_RE.search(lower):
        score -= 8.0
    if re.search(r"(.)\1\1", password):   # три одинаковых подряд
        score -= 10.0
    return max(0.0, min(100.0, score))


def suggestions(password: str) -> list[str]:
    """Набор конкретных рекомендаций по улучшению пароля (max 6)."""
    tips: list[str] = []
    if not password:
        return ["Введите пароль для анализа."]
    if password.lower() in COMMON_PASSWORDS:
        tips.append("Это очень распространённый пароль — сгенерируйте новый.")
    if len(password) < 12:
        tips.append(f"Увеличьте длину до 16+ символов (сейчас {len(password)}).")

    report = check_strength(password)
    classes = set(report.categories)
    if not classes:
        tips.append("Пароль не содержит символов.")
    if "A-Z" not in classes:
        tips.append("Добавьте заглавные буквы.")
    if "a-z" not in classes:
        tips.append("Добавьте строчные буквы.")
    if "0-9" not in classes:
        tips.append("Добавьте цифры.")
    if "спецсимволы" not in classes:
        tips.append("Добавьте спецсимволы (!@#$…).")
    if re.search(r"(.)\1\1", password):
        tips.append("Убрать повторяющиеся блоки символов (например, «aaa»).")
    if _SEQUENCE_RE.search(password.lower()):
        tips.append("Убрать очевидные последовательности (123, qwerty…).")
    if len(set(password)) < max(3, len(password) // 2):
        tips.append("Используйте более разнообразные символы.")
    return tips[:6]

