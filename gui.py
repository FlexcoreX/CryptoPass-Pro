"""
gui.py — оконный интерфейс (Tkinter) CryptoPass Pro, визуальный редизайн.

Тёмная «фирменная» тема, градиентная шапка, интерактивный анализ с
гейджем надёжности и рекомендациями. Функционал:
  * Пароль — все чарсет-параметры + свои/запрещённые символы, запрет
    повторений рядом, равномерное распределение, выбор количества вариантов;
  * Парольная фраза — слова из встроенного словаря (secrets);
  * Произносимый — фонитический пароль из слогов CV/VC/CVC;
  * Умный режим — пресеты и свободный текстовый запрос (NLP-парсер);
  * Анализатор — энтропия, рейтинг, шкала, время взлома, качество,
    рекомендации (живое пересчитывание гейджа при вводе);
  * История — локальная, только в памяти, копирование и очистка.

Криптография — модуль generator (secrets). GUI — встроенный tkinter/ttk.
"""

from __future__ import annotations

import ctypes
import sys
import tkinter as tk
from dataclasses import dataclass
from tkinter import ttk
from typing import Callable

import generator
import analyzer
import parser as query_parser

from generator import (
    CharsetOptions,
    PassphraseOptions,
    generate_password,
    generate_passphrase,
    generate_phonetic_password,
    passphrase_entropy_bits,
    DEFAULT_WORDLIST,
    PASSWORD_MIN_LENGTH,
    PASSWORD_MAX_LENGTH,
    PASSPHRASE_MIN_WORDS,
    PASSPHRASE_MAX_WORDS,
    GeneratorError,
)
from analyzer import check_strength, quality_score, suggestions, StrengthReport

# ---------------------------------------------------------------------------
# Палитра (тёмная тема)
# ---------------------------------------------------------------------------
BG = "#0e1220"
BG_PANEL = "#151b2e"
BG_CARD = "#1b2338"
BG_HEADER = "#0a0e1a"
BG_INPUT = "#111827"
ACCENT = "#4f8cff"
ACCENT_DARK = "#3b74e0"
GOLD = "#f6c453"
TEXT = "#dee5f1"
TEXT_DIM = "#8b95a7"
GREEN = "#3ddc84"
YELLOW = "#ffb74d"
RED = "#ff6b6b"
SELECT_BG = "#2a3a63"

# Минимальное число вариантов в пакете и его максимум.
MIN_BATCH = 1
MAX_BATCH = 30
DEFAULT_BATCH = 10

# Максимум записей в истории сессии.
HISTORY_LIMIT = 100

# Кэш предосторожностей для футера («Совет дня»).
TIPS = (
    "Не используйте один пароль для нескольких аккаунтов.",
    "Длина 16+ символов делает перебор практически бессмысленным.",
    "Парольные фразы легче запомнить, чем мешанину символов.",
    "Не допускайте пароли из личных данных: имя, год рождения, телефон.",
    "Менеджер паролей удобнее, чем хранить пароли в записках.",
    "Энтропия растёт с длиной и числом используемых классов символов.",
    "Модуль secrets основан на системном CSPRNG — никакого предсказуемого random.",
)


@dataclass
class Candidate:
    """Один сгенерированный вариант + метаданные для отображения."""

    password: str
    label: str
    bits: float
    is_phrase: bool
    quality: float = 0.0

    def summary(self) -> str:
        return f"{self.password}   [качество {self.quality:.0f}/100]"


# ---------------------------------------------------------------------------
# Тема и стили (ttk 'clam' + фирменные цвета)
# ---------------------------------------------------------------------------
def configure_theme(root: tk.Tk) -> None:
    """Настраивает тёмную фирменную тему интерфейса."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    font = "Segoe UI"

    style.configure("TNotebook", background=BG, tabmargins=(0, 4, 4, 0))
    style.configure("TNotebook.Tab", background=BG_CARD, foreground=TEXT_DIM,
                    padding=(14, 8), font=(font, 10, "bold"))
    style.map("TNotebook.Tab",
              background=[("selected", ACCENT)],
              foreground=[("selected", "#ffffff")])

    # Базовые элементы — тёмная «плитка» вместо системных серых tonal.
    style.configure("TFrame", background=BG)
    style.configure("TPanedwindow", background=BG)
    style.configure("TLabel", background=BG, foreground=TEXT, font=(font, 10))

    style.configure("TLabelframe", background=BG, borderwidth=0, relief="flat")
    style.configure("TLabelframe.Label", background=BG, foreground=TEXT,
                    font=(font, 10, "bold"))

    style.configure("TCheckbutton", background=BG, foreground=TEXT, font=(font, 10))
    style.map("TCheckbutton", background=[("active", "#10162a")],
              foreground=[("active", "#ffffff")])
    style.configure("TRadiobutton", background=BG, foreground=TEXT, font=(font, 10))
    style.map("TRadiobutton", background=[("active", "#10162a")],
              foreground=[("active", "#ffffff")])

    style.configure("Primary.TButton", background=ACCENT, foreground="#ffffff",
                    font=(font, 10, "bold"), padding=(14, 8), borderwidth=0,
                    focusthickness=0)
    style.map("Primary.TButton", background=[("active", ACCENT_DARK)])
    style.configure("Secondary.TButton", background=BG_CARD, foreground=TEXT,
                    font=(font, 10), padding=(12, 7), borderwidth=0,
                    focusthickness=0)
    style.map("Secondary.TButton", background=[("active", "#2a3a63")])

    style.configure("TEntry", fieldbackground=BG_INPUT, foreground=TEXT,
                    insertcolor=TEXT, padding=6)
    style.configure("TCombobox", fieldbackground=BG_INPUT, foreground=TEXT,
                    background=BG_CARD, padding=6)
    style.map("TCombobox", fieldbackground=[("readonly", BG_INPUT)])
    style.configure("TSpinbox", fieldbackground=BG_INPUT, foreground=TEXT,
                    background=BG_CARD, arrowcolor=TEXT, padding=6)

    root.configure(bg=BG)


# ---------------------------------------------------------------------------
# Декоративные элементы
# ---------------------------------------------------------------------------
class GradientHeader(tk.Canvas):
    """Шапка приложения: градиент, заголовок, подзаголовок, бейдж."""

    def __init__(self, parent, width: int = 900, height: int = 112) -> None:
        super().__init__(parent, width=width, height=height, highlightthickness=0)
        self._draw(width, height)

    def _draw(self, width: int, height: int) -> None:
        # Вертикальный градиент от BG_HEADER к глубокому синему.
        for step in range(0, height, 2):
            t = step / height
            color = _lerp((10, 14, 26), (23, 41, 92), t)
            self.create_line(0, step, width, step, fill=_rgb(color))

        # Надпись заголовка.
        self.create_text(
            26, 34, text="CryptoPass Pro", fill="#ffffff",
            font=("Segoe UI", 20, "bold"), anchor="w")
        self.create_text(
            26, 64, text="Криптографически стойкий генератор паролей "
                        "— только модуль secrets",
            fill="#aeb8d0", font=("Segoe UI", 11), anchor="w")
        # Бейдж в правом верхнем углу.
        self.create_text(
            width - 24, 34, text="CSPRNG • secrets", fill=GOLD,
            font=("Segoe UI", 10, "bold"), anchor="e")
        # Акцентная подчёркивающая линия.
        self.create_line(14, height - 8, width - 14, height - 8,
                         fill=ACCENT, width=2)


def _lerp(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def _rgb(color: tuple[int, int, int]) -> str:
    return "#%02x%02x%02x" % color


class MeterBar(tk.Canvas):
    """Гейдж надёжности: скруглённый шкала с процентом."""

    def __init__(self, parent, width: int = 260, height: int = 30) -> None:
        super().__init__(parent, width=width, height=height,
                         bg=BG_PANEL, highlightthickness=0)
        self.__width = width
        self.__height = height
        self.draw(0.0, TEXT_DIM)

    def draw(self, progress: float, color: str) -> None:
        """Перерисовывает шкалу: progress 0..1, color — hex."""
        self.delete("all")
        w, h = self.__width, self.__height
        y0, y1 = 4, h - 4
        self._shape(0, y0, w - 4, y1, BG_INPUT)
        filled = int((w - 8) * max(0.0, min(1.0, progress)))
        if filled > 4:
            self._shape(4, y0, 4 + filled, y1, color)
        self.create_text(w // 2, h // 2, text=f"{progress * 100:.0f}%",
                         fill=TEXT, font=("Segoe UI", 10, "bold"))

    def _shape(self, x0: int, y0: int, x1: int, y1: int, fill: str) -> None:
        """Рисует скруглённый прямоугольник."""
        r = (y1 - y0) // 2
        cx0, cx1 = x0 + r, x1 - r
        if cx1 < cx0:
            cx1 = cx0
        self.create_oval(x0, y0, x0 + r * 2, y1, fill=fill, outline="")
        self.create_oval(x1 - r * 2, y0, x1, y1, fill=fill, outline="")
        self.create_rectangle(cx0, y0, cx1, y1 + 1, fill=fill, outline="")


# ---------------------------------------------------------------------------
# Анимированные кнопки (hover / press / bounce)
# ---------------------------------------------------------------------------
# Палитра вариантов: (base, hover, pressed, border).
_BUTTON_PALETTES: dict[str, tuple[str, str, str, str]] = {
    "primary": (ACCENT, "#6ea5ff", "#3b74e0", "#b9d4ff"),
    "secondary": (BG_CARD, "#24334f", "#2e4060", "#3b4b6e"),
    "gold": (GOLD, "#ffe08a", "#e0b03c", "#fff3cf"),
}


def _hex_to_rgb(color: str) -> tuple[int, int, int]:
    color = color.lstrip("#")
    return tuple(int(color[i:i + 2], 16) for i in (0, 2, 4))


def _lerp_color(a: str, b: str, t: float) -> str:
    ar, br = _hex_to_rgb(a), _hex_to_rgb(b)
    rgb = tuple(round(ar[i] + (br[i] - ar[i]) * t) for i in range(3))
    return "#%02x%02x%02x" % rgb


class AnimatedButton(tk.Frame):
    """Плоская кнопка с плавными анимациями.

    * hover: цвет при наведении перетекает в hover-оттенок за ~140 мс;
    * press: цвет уходит в «pressed», рамка подсвечивается, кнопка слегка
      «поджимается» (уменьшение внутреннего padding);
    * release: пружинный возврат к исходному размеру/цвету и command.
    """

    STEP_MS = 16

    def __init__(self, master, text: str = "", command: Callable[[], None] | None = None,
                 variant: str = "primary", font: tuple | None = None,
                 internal_pad: tuple[int, int] | None = None) -> None:
        palette = _BUTTON_PALETTES.get(variant, _BUTTON_PALETTES["secondary"])
        self._base, self._hover, self._pressed_color, self._border = palette
        self._cur_bg = self._base
        self._cur_border = self._border
        self._command = command
        self._font = font or ("Segoe UI", 10,
                               "bold" if variant == "primary" else "normal")
        self._i_pad = internal_pad or ((14, 8) if variant == "primary" else (11, 7))
        self._anim: dict | None = None
        self._after_id: str | None = None
        self._hovered = False
        self._pressed = False

        pad = 2  # толщина «рамки» вокруг кнопки
        super().__init__(master, bg=self._cur_border)
        self._btn = tk.Button(
            self, text=text, bg=self._cur_bg, fg="#ffffff",
            relief="flat", bd=0, font=self._font,
            activebackground=self._cur_bg, cursor="hand2",
            highlightthickness=0,
            padx=self._i_pad[0], pady=self._i_pad[1])
        self._btn.pack(fill="both", expand=True, padx=pad, pady=pad)

        # Анимации на событиях.
        self._btn.bind("<Enter>", self._on_enter)
        self._btn.bind("<Leave>", self._on_leave)
        self._btn.bind("<ButtonPress-1>", self._on_press)
        self._btn.bind("<ButtonRelease-1>", self._on_release)
        # Рамка тоже реагирует на курсор.
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        # Возможность управления с клавиатуры (Return).
        self._btn.bind("<Return>", self._on_press)
        self._btn.bind("<Return>", self._on_release, add="+")

    # -- программный тест -------------------------------------------------
    def simulate(self, action: str) -> None:
        """Программный запуск анимаций ('hover'/'leave'/'press'/'release')."""
        handler = {"hover": self._on_enter, "leave": self._on_leave,
                   "press": self._on_press, "release": self._on_release}.get(action)
        if handler:
            handler(None)

    # -- события ----------------------------------------------------------
    def _on_enter(self, _event: object) -> None:
        self._hovered = True
        if not self._pressed:
            self._animate_to(self._hover, self._border, 140)

    def _on_leave(self, _event: object) -> None:
        self._hovered = False
        if not self._pressed:
            self._animate_to(self._base, self._border, 180)

    def _on_press(self, _event: object) -> None:
        self._pressed = True
        self._animate_to(self._pressed_color, "#dfe9ff", 70,
                         pad_to=(self._i_pad[0] - 3, self._i_pad[1] - 2))

    def _on_release(self, _event: object) -> None:
        if not self._pressed:
            return
        self._pressed = False
        target = self._hover if self._hovered else self._base
        self._animate_to(target, self._border, 220, pad_to=self._i_pad)
        if self._command is not None:
            self._command()

    # -- анимационный двигатель ------------------------------------------
    def _animate_to(self, bg_to: str, border_to: str,
                    duration: int = 140,
                    pad_to: tuple[int, int] | None = None) -> None:
        self._stop()
        pad_from = (int(self._btn.cget("padx")), int(self._btn.cget("pady")))
        steps = max(2, int(duration / self.STEP_MS))
        self._anim = {
            "bg0": self._cur_bg, "bg1": bg_to,
            "br0": self._cur_border, "br1": border_to,
            "p0": pad_from, "p1": pad_to or pad_from,
            "i": 0, "steps": steps,
        }
        self._tick()

    def _tick(self) -> None:
        if self._anim is None:
            return
        a = self._anim
        t = a["i"] / a["steps"]
        bg = _lerp_color(a["bg0"], a["bg1"], t)
        border = _lerp_color(a["br0"], a["br1"], t)
        px = max(2, round(a["p0"][0] + (a["p1"][0] - a["p0"][0]) * t))
        py = max(1, round(a["p0"][1] + (a["p1"][1] - a["p0"][1]) * t))
        self._cur_bg = bg
        self._cur_border = border
        self.configure(bg=border)
        self._btn.configure(bg=bg, activebackground=bg, padx=px, pady=py)
        if a["i"] >= a["steps"]:
            self._anim = None
            return
        a["i"] += 1
        self._after_id = self.after(self.STEP_MS, self._tick)

    def _stop(self) -> None:
        self._anim = None
        if self._after_id is not None:
            try:
                self.after_cancel(self._after_id)
            except Exception:  # noqa: BLE001
                pass
            self._after_id = None


# ---------------------------------------------------------------------------
# Главное окно
# ---------------------------------------------------------------------------
class PasswordApp(tk.Tk):
    """Оконный интерфейс приложения."""

    def __init__(self) -> None:
        super().__init__()
        self.title("CryptoPass Pro — генератор паролей")
        self.geometry("940x740")
        self.minsize(860, 660)
        configure_theme(self)

        self.candidates: list[Candidate] = []
        self.history: list[Candidate] = []
        self.last_generate: Callable[[], None] | None = None

        # --- вкладка «Пароль» ---
        self.var_upper = tk.BooleanVar(value=True)
        self.var_lower = tk.BooleanVar(value=True)
        self.var_digits = tk.BooleanVar(value=True)
        self.var_special = tk.BooleanVar(value=True)
        self.var_exclude = tk.BooleanVar(value=True)
        self.var_guarantee = tk.BooleanVar(value=True)
        self.var_no_adjacent = tk.BooleanVar(value=True)
        self.var_balanced = tk.BooleanVar(value=False)
        self.var_length = tk.IntVar(value=16)
        self.var_batch = tk.IntVar(value=DEFAULT_BATCH)
        self.var_extra = tk.StringVar()
        self.var_forbidden = tk.StringVar()

        # --- вкладка «Парольная фраза» ---
        self.var_words = tk.IntVar(value=4)
        self.var_sep = tk.StringVar(value="-")
        self.var_case = tk.StringVar(value="Каждое с заглавной")
        self.var_add_digit = tk.BooleanVar(value=True)
        self.var_add_symbol = tk.BooleanVar(value=False)
        self.var_exclude_words = tk.BooleanVar(value=False)

        # --- вкладка «Произносимый» ---
        self.var_phon_len = tk.IntVar(value=12)
        self.var_phon_cap = tk.BooleanVar(value=True)
        self.var_phon_digit = tk.BooleanVar(value=True)
        self.var_phon_ambig = tk.BooleanVar(value=True)

        # --- вкладка «Умный режим» ---
        self.var_preset = tk.StringVar()
        self.var_query = tk.StringVar()

        # --- вкладка «Анализатор» ---
        self.var_manual = tk.StringVar()
        self.var_hide = tk.BooleanVar(value=True)

        self._build_ui()
        self._set_status("Готов к работе. ✓", "ok")

    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        from time import time_ns

        # Шапка.
        self.header = GradientHeader(self, width=940, height=112)
        self.header.pack(fill="x")

        # Вкладки.
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=6)
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        self.tab_password = ttk.Frame(self.notebook)
        self.tab_phrase = ttk.Frame(self.notebook)
        self.tab_phonetic = ttk.Frame(self.notebook)
        self.tab_smart = ttk.Frame(self.notebook)
        self.tab_analyze = ttk.Frame(self.notebook)
        self.tab_history = ttk.Frame(self.notebook)

        for widget, text in (
            (self.tab_password, "Пароль"),
            (self.tab_phrase, "Парольная фраза"),
            (self.tab_phonetic, "Произносимый"),
            (self.tab_smart, "Умный режим"),
            (self.tab_analyze, "Анализатор"),
            (self.tab_history, "История"),
        ):
            self.notebook.add(widget, text=f"  {text}  ")

        self._build_password_tab()
        self._build_phrase_tab()
        self._build_phonetic_tab()
        self._build_smart_tab()
        self._build_analyze_tab()
        self._build_history_tab()

        # Область результатов + действия.
        self._build_result_area()

        # Строка состояния и «совет дня».
        self.status = ttk.Label(self, text="", anchor="w", padding=(10, 5),
                                font=("Segoe UI", 10))
        self.status.pack(fill="x", side="bottom", padx=8, pady=(0, 2))
        self.footer = ttk.Label(self, text="", anchor="w", padding=(10, 3),
                                foreground=TEXT_DIM, font=("Segoe UI", 9))
        self.footer.pack(fill="x", side="bottom", padx=8, pady=(0, 4))
        tip = TIPS[time_ns() % len(TIPS)]
        self.footer.config(text="Совет дня:  " + tip)

    # ------------------------------------------------------------------
    # Вкладка «Пароль»
    # ------------------------------------------------------------------
    def _build_password_tab(self) -> None:
        wrap = ttk.LabelFrame(self.tab_password, text="Параметры пароля")
        wrap.pack(fill="both", expand=True, padx=12, pady=8)

        row = ttk.Frame(wrap)
        row.pack(fill="x", padx=10, pady=4)
        ttk.Label(row, text="Длина (8–128):", foreground=TEXT).pack(side="left")
        ttk.Spinbox(row, from_=PASSWORD_MIN_LENGTH, to=PASSWORD_MAX_LENGTH,
                    textvariable=self.var_length, width=5).pack(side="left", padx=6)
        ttk.Label(row, text="Вариантов (1–30):", foreground=TEXT).pack(side="left", padx=(22, 4))
        ttk.Spinbox(row, from_=MIN_BATCH, to=MAX_BATCH, textvariable=self.var_batch,
                    width=5).pack(side="left")

        charset = ttk.LabelFrame(wrap, text="Наборы символов")
        charset.pack(fill="x", padx=10, pady=4)
        for text, var in (
            ("Заглавные A–Z", self.var_upper),
            ("Строчные a–z", self.var_lower),
            ("Цифры 0–9", self.var_digits),
            ("Спецсимволы !@#…", self.var_special),
        ):
            ttk.Checkbutton(charset, text=text, variable=var).pack(side="left", padx=16, pady=2)

        flags = ttk.LabelFrame(wrap, text="Качество и правила")
        flags.pack(fill="x", padx=10, pady=4)
        ttk.Checkbutton(flags, text="Без неоднозначных символов (0, O, l, 1, I)",
                        variable=self.var_exclude).pack(anchor="w", padx=10, pady=2)
        ttk.Checkbutton(flags, text="Не допускать одинаковые символы рядом",
                        variable=self.var_no_adjacent).pack(anchor="w", padx=10, pady=2)
        ttk.Checkbutton(flags, text="Равномерное распределение символов (без частых повторений)",
                        variable=self.var_balanced).pack(anchor="w", padx=10, pady=2)
        ttk.Checkbutton(flags, text="Минимум один символ из каждой выбранной категории",
                        variable=self.var_guarantee).pack(anchor="w", padx=10, pady=2)

        custom = ttk.LabelFrame(wrap, text="Свои символы")
        custom.pack(fill="x", padx=10, pady=4)
        ttk.Label(custom, text="Добавить в пул:", foreground=TEXT).pack(side="left", padx=4)
        ttk.Entry(custom, textvariable=self.var_extra, width=20).pack(side="left", padx=6, pady=2)
        ttk.Label(custom, text="Запретить:", foreground=TEXT).pack(side="left", padx=(24, 4))
        ttk.Entry(custom, textvariable=self.var_forbidden, width=20).pack(side="left", padx=6, pady=2)

        acts = ttk.Frame(wrap)
        acts.pack(fill="x", padx=10, pady=(12, 16))
        AnimatedButton(acts, text="Сгенерировать варианты", variant="primary",
                       command=self.generate_password_now).pack(side="left")
        ttk.Label(acts, text="Варианты отсортированы по качеству (лучший сверху).",
                  foreground=TEXT_DIM).pack(side="left", padx=18)

    def generate_password_now(self) -> None:
        """Генерация пакета паролей по параметрам вкладки."""
        self.last_generate = self.generate_password_now
        options = CharsetOptions(
            upper=self.var_upper.get(),
            lower=self.var_lower.get(),
            digits=self.var_digits.get(),
            special=self.var_special.get(),
        )
        if options.selected_count == 0:
            self.report_error("Отключены все наборы символов — пароль не создать.")
            return

        length = min(max(self.var_length.get(), PASSWORD_MIN_LENGTH), PASSWORD_MAX_LENGTH)
        batch = min(max(int(self.var_batch.get()), MIN_BATCH), MAX_BATCH)
        try:
            passwords = [
                generate_password(
                    options, length,
                    exclude_ambiguous=self.var_exclude.get(),
                    guarantee_each_category=self.var_guarantee.get(),
                    extra_chars=self.var_extra.get(),
                    exclude_chars=self.var_forbidden.get(),
                    avoid_adjacent_duplicates=self.var_no_adjacent.get(),
                    balanced=self.var_balanced.get(),
                )
                for _ in range(batch)
            ]
        except GeneratorError as exc:
            self.report_error(str(exc))
            return

        self.show_results([
            Candidate(p, "Пароль", check_strength(p).entropy_bits, False,
                      quality_score(p))
            for p in passwords
        ])

    # ------------------------------------------------------------------
    # Вкладка «Парольная фраза»
    # ------------------------------------------------------------------
    def _build_phrase_tab(self) -> None:
        wrap = ttk.LabelFrame(self.tab_phrase, text="Парольная фраза")
        wrap.pack(fill="both", expand=True, padx=12, pady=8)

        row = ttk.Frame(wrap)
        row.pack(fill="x", padx=10, pady=4)
        ttk.Label(row, text="Слов (3–8):", foreground=TEXT).pack(side="left")
        ttk.Spinbox(row, from_=PASSPHRASE_MIN_WORDS, to=PASSPHRASE_MAX_WORDS,
                    textvariable=self.var_words, width=4).pack(side="left", padx=6)
        ttk.Label(row, text="Разделитель:", foreground=TEXT).pack(side="left", padx=(22, 4))
        ttk.Combobox(row, textvariable=self.var_sep, values=["-", "_", ".", ":", " "],
                     width=3, state="readonly").pack(side="left")

        case = ttk.LabelFrame(wrap, text="Регистр слов")
        case.pack(fill="x", padx=10, pady=4)
        for text in ("Каждое с заглавной", "нижний", "ВЕРХНИЙ"):
            ttk.Radiobutton(case, text=text, value=text, variable=self.var_case).pack(
                side="left", padx=16, pady=2)

        flags = ttk.LabelFrame(wrap, text="Служебные параметры")
        flags.pack(fill="x", padx=10, pady=4)
        ttk.Checkbutton(flags, text="Добавить цифру в конец",
                        variable=self.var_add_digit).pack(anchor="w", padx=10, pady=2)
        ttk.Checkbutton(flags, text="Добавить спецсимвол в конец",
                        variable=self.var_add_symbol).pack(anchor="w", padx=10, pady=2)
        ttk.Checkbutton(flags, text="Исключить слова с неоднозначными символами (0/O/l/1/I)",
                        variable=self.var_exclude_words).pack(anchor="w", padx=10, pady=2)

        acts = ttk.Frame(wrap)
        acts.pack(fill="x", padx=10, pady=(12, 16))
        AnimatedButton(acts, text="Сгенерировать фразы", variant="primary",
                       command=self.generate_passphrase_now).pack(side="left")
        ttk.Label(acts, text="Фразы из словаря (1875 слов, ~10.9 бит на слово).",
                  foreground=TEXT_DIM).pack(side="left", padx=18)

    def generate_passphrase_now(self) -> None:
        """Генерация пакета парольных фраз."""
        self.last_generate = self.generate_passphrase_now
        case_map = {"Каждое с заглавной": "capitalize", "нижний": "lower", "ВЕРХНИЙ": "upper"}
        words = min(max(self.var_words.get(), PASSPHRASE_MIN_WORDS), PASSPHRASE_MAX_WORDS)
        batch = min(max(int(self.var_batch.get()), MIN_BATCH), MAX_BATCH)
        options = PassphraseOptions(
            words=words,
            separator=self.var_sep.get(),
            case=case_map.get(self.var_case.get(), "capitalize"),
            add_digit=self.var_add_digit.get(),
            add_symbol=self.var_add_symbol.get(),
            exclude_ambiguous=self.var_exclude_words.get(),
        )
        try:
            phrases = [generate_passphrase(DEFAULT_WORDLIST, options) for _ in range(batch)]
        except GeneratorError as exc:
            self.report_error(str(exc))
            return
        bits = passphrase_entropy_bits(DEFAULT_WORDLIST, options)
        score = min(bits, 100.0)
        self.show_results([
            Candidate(p, "Парольная фраза", bits, True, score) for p in phrases
        ])
        self._set_status(
            f"Энтропия фразы: ~{bits:.1f} бит (по словарю из {len(DEFAULT_WORDLIST)} слов).",
            "info",
        )

    # ------------------------------------------------------------------
    # Вкладка «Произносимый»
    # ------------------------------------------------------------------
    def _build_phonetic_tab(self) -> None:
        wrap = ttk.LabelFrame(self.tab_phonetic, text="Произносимый пароль")
        wrap.pack(fill="both", expand=True, padx=12, pady=8)

        row = ttk.Frame(wrap)
        row.pack(fill="x", padx=10, pady=4)
        ttk.Label(row, text="Длина (8–128):", foreground=TEXT).pack(side="left")
        ttk.Spinbox(row, from_=PASSWORD_MIN_LENGTH, to=PASSWORD_MAX_LENGTH,
                    textvariable=self.var_phon_len, width=5).pack(side="left", padx=6)

        flags = ttk.LabelFrame(wrap, text="Настройки")
        flags.pack(fill="x", padx=10, pady=4)
        ttk.Checkbutton(flags, text="Начинать с заглавной буквы",
                        variable=self.var_phon_cap).pack(anchor="w", padx=10, pady=2)
        ttk.Checkbutton(flags, text="Добавить цифру в конце",
                        variable=self.var_phon_digit).pack(anchor="w", padx=10, pady=2)
        ttk.Checkbutton(flags, text="Исключить неоднозначные символы",
                        variable=self.var_phon_ambig).pack(anchor="w", padx=10, pady=2)

        info = ttk.LabelFrame(wrap, text="Как это работает")
        info.pack(fill="x", padx=10, pady=4)
        ttk.Label(info, text="Пароль собирается из «слогов» (CV / VC / CVC): "
                             "например «Gobaruk», «Tukivo», «Felanu». Его легко",
                  foreground=TEXT_DIM).pack(anchor="w", padx=10, pady=(4, 0))
        ttk.Label(info, text="произнести и запомнить по звучанию, но в словарях "
                             "его не найти. Все выборы — через secrets.",
                  foreground=TEXT_DIM).pack(anchor="w", padx=10, pady=(0, 6))

        acts = ttk.Frame(wrap)
        acts.pack(fill="x", padx=10, pady=(12, 16))
        AnimatedButton(acts, text="Сгенерировать произносимые пароли",
                       variant="primary",
                       command=self.generate_phonetic_now).pack(side="left")

    def generate_phonetic_now(self) -> None:
        """Генерация пакета произносимых паролей."""
        self.last_generate = self.generate_phonetic_now
        length = min(max(self.var_phon_len.get(), PASSWORD_MIN_LENGTH), PASSWORD_MAX_LENGTH)
        batch = min(max(int(self.var_batch.get()), MIN_BATCH), MAX_BATCH)
        try:
            passwords = [
                generate_phonetic_password(
                    length,
                    capitalize=self.var_phon_cap.get(),
                    add_digit=self.var_phon_digit.get(),
                    exclude_ambiguous=self.var_phon_ambig.get(),
                )
                for _ in range(batch)
            ]
        except GeneratorError as exc:
            self.report_error(str(exc))
            return
        self.show_results([
            Candidate(p, "Произносимый", check_strength(p).entropy_bits, False,
                      quality_score(p))
            for p in passwords
        ])

    # ------------------------------------------------------------------
    # Вкладка «Умный режим»
    # ------------------------------------------------------------------
    def _build_smart_tab(self) -> None:
        presets = ttk.LabelFrame(self.tab_smart, text="Готовый пресет")
        presets.pack(fill="x", padx=12, pady=8)
        preset_items = [c for c in query_parser.PRESET_CHOICES if not c.startswith("✍")]
        self.var_preset.set(preset_items[0])
        ttk.Combobox(presets, textvariable=self.var_preset, values=preset_items,
                     state="readonly").pack(fill="x", padx=8, pady=(6, 4))
        AnimatedButton(presets, text="Применить пресет и сгенерировать",
                       variant="primary", command=self.apply_preset).pack(
            anchor="w", padx=8, pady=(0, 8))

        freeform = ttk.LabelFrame(self.tab_smart, text="Свободный текстовый запрос")
        freeform.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        ttk.Label(freeform, text="Пример: «для банка, 20 символов, без спецсимволов»",
                  foreground=TEXT_DIM).pack(anchor="w", padx=8, pady=(6, 2))
        ttk.Entry(freeform, textvariable=self.var_query).pack(fill="x", padx=8, pady=4)
        ttk.Label(freeform, text="Парсер понимает: длину, «без спецсимволов/цифр/букв», "
                                 "«только цифры», «wifi», «банк», «пин-код», «парольная фраза "
                                 "из N слов», «произносимый пароль» и другое.",
                  foreground=TEXT_DIM).pack(anchor="w", padx=8, pady=(2, 6))
        AnimatedButton(freeform, text="Разобрать запрос и сгенерировать",
                       variant="primary", command=self.apply_query).pack(
            anchor="w", padx=8, pady=(0, 10))

    def apply_preset(self) -> None:
        """Генерация по выбранному пресету."""
        result = query_parser.result_for_preset_choice(self.var_preset.get())
        self._run_query_result(result)

    def apply_query(self) -> None:
        """Парсинг свободного запроса и генерация."""
        text = self.var_query.get().strip()
        if not text:
            self.report_error("Введите текстовый запрос.")
            return
        try:
            result = query_parser.parse_query(text)
        except query_parser.QueryParseError as exc:
            self.report_error(str(exc))
            return
        self._run_query_result(result)

    def _run_query_result(self, result: query_parser.QueryResult) -> None:
        """Генерация по результату разбора запроса/пресета."""
        batch = min(max(int(self.var_batch.get()), MIN_BATCH), MAX_BATCH)

        if result.mode == "passphrase":
            options = PassphraseOptions(
                words=result.pass_words, separator=result.separator, case=result.case,
                add_digit=result.add_digit, add_symbol=result.add_symbol,
                exclude_ambiguous=result.exclude_ambiguous,
            )
            try:
                phrases = [generate_passphrase(DEFAULT_WORDLIST, options) for _ in range(batch)]
            except GeneratorError as exc:
                self.report_error(str(exc))
                return
            bits = passphrase_entropy_bits(DEFAULT_WORDLIST, options)
            score = min(bits, 100.0)
            self.show_results([
                Candidate(p, "Умный режим (фраза)", bits, True, score) for p in phrases
            ])
            self._set_status(f"Разобрано: {result.description}", "info")
            return

        if result.mode == "phonetic":
            length = result.length or 12
            try:
                passwords = [
                    generate_phonetic_password(
                        length, capitalize=True, add_digit=True, exclude_ambiguous=True)
                    for _ in range(batch)
                ]
            except GeneratorError as exc:
                self.report_error(str(exc))
                return
            self.show_results([
                Candidate(p, "Умный режим (произносимый)",
                          check_strength(p).entropy_bits, False, quality_score(p))
                for p in passwords
            ])
            self._set_status(f"Разобрано: {result.description}", "info")
            return

        options = CharsetOptions(
            upper=result.upper, lower=result.lower,
            digits=result.digits, special=result.special,
        )
        length = result.length or generator.PASSWORD_MIN_LENGTH
        try:
            passwords = [
                generate_password(
                    options, length,
                    exclude_ambiguous=result.exclude_ambiguous,
                    avoid_adjacent_duplicates=True,
                    balanced=(result.length or 8) >= 16,
                )
                for _ in range(batch)
            ]
        except GeneratorError as exc:
            self.report_error(str(exc))
            return
        self.show_results([
            Candidate(p, "Умный режим", check_strength(p).entropy_bits, False,
                      quality_score(p))
            for p in passwords
        ])
        self._set_status(f"Разобрано: {result.description}", "info")

    # ------------------------------------------------------------------
    # Вкладка «Анализатор»
    # ------------------------------------------------------------------
    def _build_analyze_tab(self) -> None:
        frame = ttk.LabelFrame(self.tab_analyze, text="Проверка надёжности")
        frame.pack(fill="both", expand=True, padx=12, pady=8)

        ttk.Label(frame, text="Введите пароль или парольную фразу (оценка в реальном "
                              "времени):", foreground=TEXT).pack(anchor="w", padx=8, pady=(8, 2))
        self.analyze_entry = ttk.Entry(frame, textvariable=self.var_manual,
                                       font=("Consolas", 12), show="•")
        self.analyze_entry.pack(fill="x", padx=8, pady=4)

        row = ttk.Frame(frame)
        row.pack(fill="x", padx=8, pady=2)
        ttk.Checkbutton(row, text="Скрывать ввод",
                        variable=self.var_hide, command=self._toggle_manual_show).pack(
            side="left")
        AnimatedButton(row, text="Полный отчёт", variant="primary",
                       command=self.evaluate_manual).pack(side="left", padx=16)

        gauge = ttk.LabelFrame(frame, text="Живая шкала надёжности")
        gauge.pack(fill="x", padx=8, pady=(6, 2))
        self.meter = MeterBar(gauge, width=340)
        self.meter.pack(side="left", padx=10, pady=8)
        self.live_label = ttk.Label(gauge, text="", foreground=TEXT_DIM,
                                    font=("Segoe UI", 10, "bold"))
        self.live_label.pack(side="left", padx=12)
        self.var_manual.trace_add("write", self._on_manual_change)

        ttk.Separator(frame, orient="horizontal").pack(fill="x", padx=8, pady=8)
        ttk.Label(frame, text="Как интерпретировать:", foreground=TEXT_DIM).pack(
            anchor="w", padx=8)
        for line in (
            "  •  до 40 бит          — Слабый",
            "  •  40–59 бит            — Средний",
            "  •  60–99 бит            — Надёжный (рекомендуется)",
            "  •  больше 100 бит       — Взлом практически невозможен",
        ):
            ttk.Label(frame, text=line, foreground=TEXT_DIM).pack(anchor="w", padx=14)

    @staticmethod
    def _hex_for_rating(report: StrengthReport) -> str:
        color = report.rating_color
        if "green" in color:
            return GREEN
        if "yellow" in color:
            return YELLOW
        if "red" in color:
            return RED
        return ACCENT

    def _on_manual_change(self, *_args: object) -> None:
        """Живое пересчитывание гейджа при вводе текста."""
        password = self.var_manual.get()
        if not password:
            self.meter.draw(0.0, TEXT_DIM)
            self.live_label.config(text="")
            return
        report = check_strength(password)
        self.meter.draw(min(report.progress, 1.0), self._hex_for_rating(report))
        score = quality_score(password)
        self.live_label.config(
            text=f"{report.rating}  •  качество {score:.0f}/100")

    def _toggle_manual_show(self) -> None:
        self.analyze_entry.configure(show="" if self.var_hide.get() else "•")

    def evaluate_manual(self) -> None:
        """Полный отчёт по введённому паролю (в общую панель результатов)."""
        password = self.var_manual.get()
        if not password:
            self.report_error("Введите пароль для оценки.")
            return
        report = check_strength(password)
        self.show_report(report)
        self._set_status(f"Оценено. Длина: {report.length} символов, "
                         f"качество {quality_score(password):.0f}/100.", "info")

    # ------------------------------------------------------------------
    # Вкладка «История»
    # ------------------------------------------------------------------
    def _build_history_tab(self) -> None:
        frame = ttk.Frame(self.tab_history)
        frame.pack(fill="both", expand=True, padx=12, pady=8)

        sb = ttk.Scrollbar(frame, orient="vertical")
        self.history_list = tk.Listbox(
            frame, yscrollcommand=sb.set, font=("Consolas", 10),
            bg=BG_PANEL, fg=TEXT, selectbackground=SELECT_BG,
            selectforeground="#ffffff")
        sb.config(command=self.history_list.yview)
        self.history_list.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        acts = ttk.Frame(self.tab_history)
        acts.pack(fill="x", padx=12, pady=(0, 12))
        AnimatedButton(acts, text="Скопировать выбранный из истории",
                       variant="secondary",
                       command=self.copy_history_selected).pack(side="left", padx=2)
        AnimatedButton(acts, text="Очистить историю", variant="secondary",
                       command=self.clear_history).pack(side="left", padx=6)
        ttk.Label(acts, text="Пароли хранятся только в памяти и исчезнут при выходе.",
                  foreground=TEXT_DIM).pack(side="right")

    def _on_tab_changed(self, _event: object) -> None:
        if self.notebook.index("current") == 5:  # вкладка «История»
            self._refresh_history_list()

    def add_to_history(self, candidate: Candidate) -> None:
        self.history.append(candidate)
        if len(self.history) > HISTORY_LIMIT:
            del self.history[0]
        self._refresh_history_list()

    def _refresh_history_list(self) -> None:
        self.history_list.delete(0, "end")
        for index, entry in enumerate(self.history, 1):
            self.history_list.insert("end", f"{index}. {entry.summary()}")

    def copy_history_selected(self) -> None:
        selection = self.history_list.curselection()
        if not selection:
            self.report_error("Выберите запись из истории.")
            return
        self.copy_to_clipboard(self.history[selection[0]])

    def save_selected(self) -> None:
        selection = self.results_list.curselection()
        if not selection:
            self.report_error("Сначала выберите вариант из списка результатов.")
            return
        self.add_to_history(self.candidates[selection[0]])
        self._set_status("Вариант добавлен в историю.", "ok")

    def clear_history(self) -> None:
        self.history.clear()
        self._refresh_history_list()
        self._set_status("История очищена.", "info")

    # ------------------------------------------------------------------
    # Область результатов
    # ------------------------------------------------------------------
    def _build_result_area(self) -> None:
        box = ttk.LabelFrame(self, text="Результаты и отчёт")
        box.pack(fill="both", expand=True, padx=8, pady=(0, 4))

        pane = ttk.PanedWindow(box, orient="horizontal")
        pane.pack(fill="both", expand=True, padx=6, pady=4)

        left = ttk.Frame(pane)
        ttk.Label(left, text="Варианты (лучший сверху):", foreground=TEXT_DIM).pack(
            anchor="w")
        sb = ttk.Scrollbar(left, orient="vertical")
        self.results_list = tk.Listbox(
            left, height=7, yscrollcommand=sb.set, font=("Consolas", 10),
            bg=BG_PANEL, fg=TEXT, selectbackground=SELECT_BG,
            selectforeground="#ffffff")
        sb.config(command=self.results_list.yview)
        self.results_list.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.results_list.bind("<<ListboxSelect>>", self._on_result_select)
        pane.add(left, weight=1)

        right = ttk.Frame(pane)
        ttk.Label(right, text="Отчёт:", foreground=TEXT_DIM).pack(anchor="w")
        self.report = tk.Text(
            right, height=9, width=46, wrap="word", state="disabled",
            bg=BG_PANEL, fg=TEXT, font=("Consolas", 10), bd=1, relief="solid")
        self.report.pack(fill="both", expand=True)
        pane.add(right, weight=2)

        actions = ttk.Frame(box)
        actions.pack(fill="x", padx=6, pady=(0, 6))
        AnimatedButton(actions, text="Ещё варианты", variant="primary",
                       command=self.regenerate_now).pack(side="left", padx=2)
        AnimatedButton(actions, text="Скопировать выбранный",
                       variant="secondary",
                       command=self.copy_selected).pack(side="left", padx=6)
        AnimatedButton(actions, text="Сохранить в историю",
                       variant="secondary",
                       command=self.save_selected).pack(side="left", padx=2)

        # Теги цветового оформления отчёта.
        self.report.tag_config("head", font=("Segoe UI", 11, "bold"), foreground="#ffffff")
        self.report.tag_config("good", foreground=GREEN)
        self.report.tag_config("warn", foreground=YELLOW)
        self.report.tag_config("bad", foreground=RED)
        self.report.tag_config("info", foreground=TEXT)

    def regenerate_now(self) -> None:
        """Перегенерирует пакет по последнему сценарию."""
        if self.last_generate is None:
            self.report_error("Сначала сгенерируйте пароли в любой вкладке.")
            return
        self.last_generate()

    # ------------------------------------------------------------------
    # Отображение результатов
    # ------------------------------------------------------------------
    def show_results(self, candidates: list[Candidate]) -> None:
        """Показывает пакет, отсортированный по качеству (лучший сверху)."""
        if not candidates:
            return
        ordered = sorted(candidates, key=lambda c: c.quality, reverse=True)
        self.candidates = ordered
        self.results_list.delete(0, "end")
        for index, candidate in enumerate(ordered, 1):
            self.results_list.insert("end", f"{index}. {candidate.summary()}")
        self.results_list.selection_clear(0, "end")
        self.results_list.selection_set(0)
        self._preview_report(ordered[0])
        self._set_status(
            f"Сгенерировано вариантов: {len(ordered)}. Лучший по качеству выделен.",
            "ok")

    def _on_result_select(self, _event: object) -> None:
        selection = self.results_list.curselection()
        if selection and selection[0] < len(self.candidates):
            self._preview_report(self.candidates[selection[0]])

    def _preview_report(self, candidate: Candidate) -> None:
        if candidate.is_phrase:
            self._show_phrase_report(candidate)
        else:
            self.show_report(check_strength(candidate.password))

    def _show_phrase_report(self, candidate: Candidate) -> None:
        self._write_lines([
            (f"Парольная фраза", "head"),
            (f"Энтропия (по словарю из {len(DEFAULT_WORDLIST)} слов): "
             f"~{candidate.bits:.1f} бит", "info"),
            (f"Качество: {candidate.quality:.0f}/100", "good"),
            ("Запоминаемая фраза: надёжность оценивается по размеру словаря.",
             "info"),
        ])

    @staticmethod
    def _rating_tag(report: StrengthReport) -> str:
        color = report.rating_color
        if "green" in color:
            return "good"
        if "yellow" in color:
            return "warn"
        if "red" in color:
            return "bad"
        return "info"

    @staticmethod
    def _bar(report: StrengthReport, width: int = 24) -> str:
        filled = round(report.progress * width)
        return "█" * filled + "░" * (width - filled)

    def show_report(self, report: StrengthReport) -> None:
        """Полный отчёт: характеристики, шкала, время взлома, рекомендации."""
        tag = self._rating_tag(report)
        score = quality_score(report.password)
        lines: list[tuple[str, str]] = [
            ("Оценка надёжности", "head"),
            (f"Длина: {report.length} символов  •  Алфавит: "
             f"{report.pool_size} символов", "info"),
            (f"Классы символов: {report.categories_labels}", "info"),
            (f"Энтропия: {report.entropy_bits:.1f} бит", "info"),
            (f"Рейтинг: {report.rating}", tag),
            (f"Шкала: [{self._bar(report)}]", tag),
            (f"Качество: {score:.0f}/100", tag),
            ("", "info"),
            ("Примерное время полного перебора:", "info"),
        ]
        for scenario, human in report.time_to_crack.items():
            lines.append((f"  {scenario}: {human}", "info"))

        tips = suggestions(report.password)
        if tips:
            lines.append(("", "info"))
            lines.append(("Рекомендации:", "head"))
            lines.extend((f"  • {tip}", "info") for tip in tips)

        self._write_lines(lines)

    def _write_lines(self, lines: list[tuple[str, str]]) -> None:
        self.report.config(state="normal")
        self.report.delete("1.0", "end")
        for text, tag in lines:
            self.report.insert("end", text + "\n", tag)
        self.report.config(state="disabled")

    # ------------------------------------------------------------------
    # Буфер обмена, статус, ошибки
    # ------------------------------------------------------------------
    def copy_selected(self) -> None:
        """Копирует выбранный вариант в буфер и добавляет его в историю."""
        selection = self.results_list.curselection()
        if not selection:
            self.report_error("Сначала выберите вариант из списка.")
            return
        candidate = self.candidates[selection[0]]
        if self.copy_to_clipboard(candidate):
            self.add_to_history(candidate)

    def copy_to_clipboard(self, candidate: Candidate) -> bool:
        try:
            import pyperclip
            pyperclip.copy(candidate.password)
        except Exception:  # noqa: BLE001 — буфер может быть недоступен
            self.report_error("Не удалось скопировать в буфер обмена.")
            return False
        self._set_status(
            f"Скопировано в буфер обмена ({candidate.label}).", "ok")
        return True

    def _set_status(self, message: str, kind: str = "info") -> None:
        color = {"ok": GREEN, "error": RED, "info": TEXT_DIM}.get(kind, TEXT_DIM)
        self.status.config(text=message, foreground=color)

    def report_error(self, message: str) -> None:
        self._write_lines([("Ошибка", "bad"), (message, "bad")])
        self._set_status(message, "error")


# ---------------------------------------------------------------------------
# Запуск
# ---------------------------------------------------------------------------
def run() -> int:
    """Запускает оконное приложение."""
    if sys.platform.startswith("win"):
        # Чёткие шрифты на высокоплотных экранах Windows.
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:  # noqa: BLE001
            pass
    app = PasswordApp()
    app.mainloop()
    return 0