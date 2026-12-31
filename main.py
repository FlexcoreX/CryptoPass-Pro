"""
main.py — точка входа приложения CryptoPass Pro (оконная версия).

По умолчанию запускается оконный интерфейс (gui.py) на встроенном
tkinter. Для разработки/CI доступен флаг --selftest: быстрая самопроверка
криптоядра, анализатора и парсера без GUI и внешних зависимостей.
"""

from __future__ import annotations

import sys
from typing import Callable


def _raises(func: Callable[[], object]) -> bool:
    """True, если вызов func бросает исключение (ожидаемое поведение)."""
    try:
        func()
        return False
    except Exception:  # noqa: BLE001
        return True


def run_selftest() -> int:
    """Автономная самопроверка модулей (вывод обычным print)."""
    import analyzer
    import generator
    import parser as query_parser
    from generator import (
        CharsetOptions,
        PassphraseOptions,
        generate_password,
        generate_passphrase,
        generate_phonetic_password,
        passphrase_entropy_bits,
        DEFAULT_WORDLIST,
        AMBIGUOUS_CHARS,
        CHARS_SPECIAL,
        GeneratorError,
    )
    from analyzer import check_strength, quality_score, suggestions

    failures: list[str] = []

    def check(name: str, condition: bool) -> None:
        print(f"  [{'ok' if condition else 'FAIL'}] {name}")
        if not condition:
            failures.append(name)

    # --- generator: обычный пароль ----
    opts_all = CharsetOptions(True, True, True, True)
    samples = [generate_password(opts_all, 12, exclude_ambiguous=True) for _ in range(200)]
    check("все пароли длины 12", all(len(p) == 12 for p in samples))
    check("нет неоднозначных символов (0/O/l/1/I)",
          all(any(c in AMBIGUOUS_CHARS for c in p) is False for p in samples))
    check("есть символ из каждой категории",
          all(any(c.isupper() for c in p) and any(c.islower() for c in p)
              and any(c.isdigit() for c in p) and any(c in CHARS_SPECIAL for c in p)
              for p in samples))
    check("расширение длины (1 -> 4 категории)",
          len(generate_password(opts_all, 1, exclude_ambiguous=True)) == 4)
    check("ошибка: все наборы отключены",
          _raises(lambda: generate_password(
              CharsetOptions(False, False, False, False), 16)))
    check("ошибка: длина вне диапазона", _raises(lambda: generate_password(opts_all, 0)))

    # --- generator: парольная фраза ----
    phrase = generate_passphrase(
        DEFAULT_WORDLIST,
        PassphraseOptions(words=4, separator="-", case="capitalize"))
    check("фраза состоит из 4 слов", len(phrase.split("-")) == 4)
    check("в фразе есть цифра в конце", phrase[-1:].isdigit())
    check("энтропия фразы > 30 бит",
          passphrase_entropy_bits(DEFAULT_WORDLIST, PassphraseOptions(words=4)) > 30)
    check("ошибка: 9 слов недопустимы",
          _raises(lambda: generate_passphrase(
              DEFAULT_WORDLIST, PassphraseOptions(words=9))))

    # --- analyzer ----
    check("анализатор: '123' — Слабый", check_strength("123").rating == "Слабый")
    check("анализатор: cильный > 60 бит",
          check_strength("Tr0ub4dor&3").entropy_bits > 60)

    # --- parser: примеры из ТЗ ----
    r1 = query_parser.parse_query("Для банка, 20 символов, без спецсимволов")
    check("парсер: банк — длина 20, без спецсимволов",
          r1.length == 20 and r1.special is False)
    r2 = query_parser.parse_query("Максимальная защита для Wi-Fi")
    check("парсер: Wi-Fi — длина 32, все классы",
          r2.length == 32 and r2.upper and r2.lower and r2.digits and r2.special)
    r3 = query_parser.parse_query("Пин-код из 6 цифр")
    check("парсер: PIN — длина 6, только цифры",
          r3.length == 6 and r3.digits and not (r3.upper or r3.lower or r3.special))

    # --- generator: произносимые + новые опции ----
    ph = generate_phonetic_password(12)
    check("произносимый: длина 12", len(ph) == 12)
    check("произносимый: заглавная в начале", ph[0].isupper())
    check("произносимый: цифра в конце", ph[-1:].isdigit())
    banned = generate_password(opts_all, 24, extra_chars="~^", exclude_chars="a1")
    check("запрещённые символы не попадают", not any(ch in "a1" for ch in banned))
    with_extras = [generate_password(opts_all, 24, extra_chars="~^",
                                     exclude_chars="a1") for _ in range(50)]
    check("свои символы попадают в пул",
          any(ch in "~^" for pw in with_extras for ch in pw))
    no_adjacent = generate_password(opts_all, 16, avoid_adjacent_duplicates=True)
    check("нет одинаковых символов рядом",
          all(a != b for a, b in zip(no_adjacent, no_adjacent[1:])))

    # --- analyzer: качество и рекомендации ----
    check("качество популярного пароля низкое", quality_score("123456") < 30)
    check("качество сильного пароля высокое", quality_score("Tr0ub4dor&3") > 60)
    check("рекомендации для '1234' не пустые", len(suggestions("1234")) > 0)

    # --- parser: фонитический режим ----
    r4 = query_parser.parse_query("произносимый пароль длиной 14")
    check("парсер: произносимый режим",
          r4.mode == "phonetic" and r4.length == 14)

    if failures:
        print(f"\nСАМОПРОВЕРКА ПРОВАЛЕНА: {len(failures)} ошибок.")
        return 1
    print("\nСамопроверка успешно завершена.")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Точка входа: GUI по умолчанию + флаги --selftest/--help."""
    args = list(sys.argv[1:] if argv is None else argv)
    if "--selftest" in args:
        return run_selftest()
    if "-h" in args or "--help" in args:
        print("CryptoPass Pro — оконный генератор паролей")
        print("Запуск: python main.py")
        print("  --selftest — самопроверка модулей (без запуска GUI)")
        return 0

    import gui
    return gui.run()


if __name__ == "__main__":
    raise SystemExit(main())