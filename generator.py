"""
generator.py — криптографическое ядро генератора паролей.

Вся генерация построена ИСКЛЮЧИТЕЛЬНО на модуле `secrets`, который
опирается на криптографически стойкий источник энтропии ОС (os.urandom).
Принципиально НЕ используется `random`, в том числе для перемешивания:
используется собственная реализация Fisher–Yates на `secrets.randbelow`.

Модуль не имеет внешних зависимостей (только стандартная библиотека).
"""

from __future__ import annotations

import math
import secrets
from dataclasses import dataclass
from typing import Final, Sequence

# ---------------------------------------------------------------------------
# Наборы символов
# ---------------------------------------------------------------------------
CHARS_UPPER: Final[str] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CHARS_LOWER: Final[str] = "abcdefghijklmnopqrstuvwxyz"
CHARS_DIGITS: Final[str] = "0123456789"
CHARS_SPECIAL: Final[str] = "!@#$%^&*()-_=+[]{};:,.<>?/~|"

# Символы, которые легко перепутать между собой (0/O, 1/l/I).
AMBIGUOUS_CHARS: Final[frozenset[str]] = frozenset("0O1lI")

# Пределы длины, рекомендуемые интерфейсом.
PASSWORD_MIN_LENGTH: Final[int] = 8
PASSWORD_MAX_LENGTH: Final[int] = 128
# Ядро само по себе допускает короткие строки (например, PIN), т.к.
# интерактивный UI (main.py) и парсер отдельно валидируют свои сценарии.
CORE_MIN_LENGTH: Final[int] = 1

# Пределы числа слов в парольной фразе.
PASSPHRASE_MIN_WORDS: Final[int] = 3
PASSPHRASE_MAX_WORDS: Final[int] = 8


# ---------------------------------------------------------------------------
# Исключения
# ---------------------------------------------------------------------------
class GeneratorError(ValueError):
    """Базовая ошибка генерации (некорректные параметры)."""


class NoCharsetsSelectedError(GeneratorError):
    """Пользователь отключил ВСЕ наборы символов."""


class EmptyPoolError(GeneratorError):
    """Итоговый пул символов пуст (всё вычеркнуто фильтром)."""


class InvalidLengthError(GeneratorError):
    """Длина вне допустимых пределов."""


class InvalidPassphraseError(GeneratorError):
    """Некорректные параметры парольной фразы."""


# ---------------------------------------------------------------------------
# Параметры набора символов
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CharsetOptions:
    """Какие классы символов разрешены в пароле."""

    upper: bool = True
    lower: bool = True
    digits: bool = True
    special: bool = True

    @property
    def selected_count(self) -> int:
        """Число включённых категорий."""
        return len(self.selected_categories)

    @property
    def selected_categories(self) -> list[str]:
        """Список категорий (строк символов) в фиксированном порядке."""
        categories: list[str] = []
        if self.upper:
            categories.append(CHARS_UPPER)
        if self.lower:
            categories.append(CHARS_LOWER)
        if self.digits:
            categories.append(CHARS_DIGITS)
        if self.special:
            categories.append(CHARS_SPECIAL)
        return categories

    def filtered_pools(self, exclude_ambiguous: bool) -> list[str]:
        """Список категорий с учётом фильтра неоднозначных символов."""
        return [_filter_charset(c, exclude_ambiguous) for c in self.selected_categories]

    def full_pool(self, exclude_ambiguous: bool) -> str:
        """Единый пул всех разрешённых символов."""
        return "".join(self.filtered_pools(exclude_ambiguous))


def _filter_charset(charset: str, exclude_ambiguous: bool) -> str:
    """Вычёркивает неоднозначные символы (0, O, l, 1, I), если требуется."""
    if not exclude_ambiguous:
        return charset
    return "".join(ch for ch in charset if ch not in AMBIGUOUS_CHARS)


# ---------------------------------------------------------------------------
# Генерация «обычного» пароля
# ---------------------------------------------------------------------------
def generate_password(
    options: CharsetOptions,
    length: int,
    *,
    exclude_ambiguous: bool = False,
    guarantee_each_category: bool = True,
    extra_chars: str = "",
    exclude_chars: str = "",
    avoid_adjacent_duplicates: bool = False,
    balanced: bool = False,
) -> str:
    """
    Генерирует случайный пароль заданной длины.

    * guarantee_each_category  — минимум один символ из каждой включённой
      категории (если длина меньше числа категорий, она автоматически
      увеличивается);
    * extra_chars              — символы пользователя, добавляемые к пулу;
    * exclude_chars            — символы, запрещённые пользователем;
    * avoid_adjacent_duplicates— запрет соседних одинаковых символов;
    * balanced                 — равномерное распределение: каждый символ
      встречается не чаще ceil(длина/|пул|) раз.
    """
    if not CORE_MIN_LENGTH <= length <= PASSWORD_MAX_LENGTH:
        raise InvalidLengthError(
            f"Длина должна быть от {CORE_MIN_LENGTH} до {PASSWORD_MAX_LENGTH}, получено: {length}."
        )

    if options.selected_count == 0:
        raise NoCharsetsSelectedError("Не выбран ни один набор символов — пароль не создать.")

    # Пул категорий с учётом фильтра неоднозначности и запрещённых символов.
    pools: list[str] = []
    for pool in options.filtered_pools(exclude_ambiguous):
        pool = _filter_excluded(pool, exclude_chars)
        if pool:
            pools.append(pool)

    # Пользовательские дополнительные символы.
    extras = _filter_excluded(extra_chars, exclude_chars)
    # Собираем единый уникальный пул (dict.fromkeys сохраняет порядок и убирает дубли).
    full_pool = "".join(dict.fromkeys("".join(pools) + extras))
    if not full_pool:
        raise EmptyPoolError(
            "Итоговый пул символов пуст: фильтры (неоднозначные/запрещённые) "
            "вычеркнули все доступные символы."
        )

    if guarantee_each_category and length < options.selected_count:
        length = options.selected_count  # расширяем длину, чтобы гарантия была возможна

    # Гарантированные «первые» символы из каждой ещё живой категории.
    guaranteed: list[str] = []
    if guarantee_each_category:
        guaranteed = [secrets.choice(pool) for pool in pools]

    max_occ = max(1, math.ceil(length / max(len(full_pool), 1))) if balanced else length
    chars = _try_compose(full_pool, length, max_occ, avoid_adjacent_duplicates, guaranteed)
    if chars is None:
        # Жёсткие ограничения оказались неразрешимыми — консервативный fallback.
        chars = guaranteed + [secrets.choice(full_pool)
                              for _ in range(length - len(guaranteed))]
    return "".join(_secrets_shuffle(chars))


def _filter_excluded(charset: str, exclude_chars: str = "") -> str:
    """Вычёркивает из строки все запрещённые пользователем символы."""
    if not exclude_chars:
        return charset
    forbidden = set(exclude_chars)
    return "".join(ch for ch in charset if ch not in forbidden)


def _try_compose(
    pool: str,
    length: int,
    max_occ: int,
    avoid_adjacent: bool,
    guaranteed: list[str],
) -> list[str] | None:
    """Пытается собрать последовательность с учётом ограничений.

    Возвращает None, если ограничения несовместимы (например, пул из одного
    символа и запрет повторений рядом) — в этом случае caller использует
    fallback без ограничений.
    """
    for _ in range(400):
        counts = {ch: 0 for ch in pool}
        result = list(guaranteed)
        last: str | None = guaranteed[-1] if guaranteed else None
        for ch in guaranteed:
            counts[ch] += 1
            if counts[ch] > max_occ:
                return None
        ok = True
        while len(result) < length:
            candidates = [
                ch for ch in pool
                if counts[ch] < max_occ
                and (not avoid_adjacent or ch != last)
            ]
            if not candidates:
                ok = False
                break
            ch = secrets.choice(candidates)
            result.append(ch)
            counts[ch] += 1
            last = ch
        if ok:
            return result
    return None


def _secrets_shuffle(items: list[str]) -> list[str]:
    """Перемешивание списка (Fisher–Yates) на secrets.randbelow.

    Стандартный random.shuffle не используется из соображений безопасности.
    """
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]
    return items


# ---------------------------------------------------------------------------
# Произносимые пароли (фонетика)
# ---------------------------------------------------------------------------
PHONETIC_CONSONANTS: Final[str] = "bcdfghjklmnpqrstvwxyz"
PHONETIC_VOWELS: Final[str] = "aeiou"


def generate_phonetic_password(
    length: int = 12,
    *,
    capitalize: bool = True,
    add_digit: bool = True,
    exclude_ambiguous: bool = True,
    extra_chars: str = "",
    exclude_chars: str = "",
) -> str:
    """
    Генерирует произносимый пароль из «слогов» (CV / VC / CVC).

    Пример: "Gobaruk7" — легко воспроизвести по звучанию, но словарно
    не угадывается. Все выборы строго через secrets.
    """
    if not CORE_MIN_LENGTH <= length <= PASSWORD_MAX_LENGTH:
        raise InvalidLengthError(
            f"Длина должна быть от {CORE_MIN_LENGTH} до {PASSWORD_MAX_LENGTH}, получено: {length}."
        )

    consonants = _filter_charset(
        _filter_excluded(PHONETIC_CONSONANTS, exclude_chars), exclude_ambiguous)
    vowels = _filter_charset(
        _filter_excluded(PHONETIC_VOWELS, exclude_chars), exclude_ambiguous)
    if not consonants or not vowels:
        raise EmptyPoolError(
            "После фильтров не осталось согласных/гласных для произносимого пароля."
        )

    def syllable(force_onset: bool = False) -> str:
        cons = secrets.choice(consonants)
        vow = secrets.choice(vowels)
        pattern = 0 if force_onset else secrets.randbelow(3)
        if pattern == 0:      # CV
            return cons + vow
        if pattern == 1:      # VC
            return vow + cons
        return cons + vow + cons  # CVC

    # «Цифра в конце» входит в объявленную длину пароля.
    target = length - 1 if (add_digit and length > 1) else length
    parts: list[str] = []
    while sum(len(p) for p in parts) < target:
        parts.append(syllable(force_onset=len(parts) == 0))
    text = "".join(parts)[:target]

    if capitalize and text:
        text = text[0].upper() + text[1:]
    if add_digit:
        digits = _filter_charset(_filter_excluded(CHARS_DIGITS, exclude_chars),
                                  exclude_ambiguous)
        if digits:
            text += secrets.choice(digits)
    return text


# ---------------------------------------------------------------------------
# Генерация парольных фраз (passphrase)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PassphraseOptions:
    """Параметры парольной фразы."""

    words: int = 4                      # число слов (3..8)
    separator: str = "-"                # разделитель между словами
    case: str = "capitalize"            # "lower" | "upper" | "capitalize"
    add_digit: bool = True              # добавить цифру в конец
    add_symbol: bool = False            # добавить спецсимвол в конец
    exclude_ambiguous: bool = False     # исключить слова с 0/O/l/1/I


def _transform_word(word: str, case: str) -> str:
    if case == "upper":
        return word.upper()
    if case == "capitalize":
        return word.capitalize()
    return word.lower()


def _word_has_ambiguous(word: str) -> bool:
    return any(ch in AMBIGUOUS_CHARS for ch in word)


def _passphrase_pool(wordlist: Sequence[str], exclude_ambiguous: bool) -> list[str]:
    return [w for w in wordlist if not (exclude_ambiguous and _word_has_ambiguous(w))]


def generate_passphrase(wordlist: Sequence[str], options: PassphraseOptions | None = None) -> str:
    """
    Строит парольную фразу из случайных слов словаря.

    Пример: "Correct-Horse-Battery-Staple-42" (case="capitalize",
    add_digit=True). Слова выбираются строго через secrets.choice.
    """
    opts = options or PassphraseOptions()
    if not PASSPHRASE_MIN_WORDS <= opts.words <= PASSPHRASE_MAX_WORDS:
        raise InvalidPassphraseError(
            f"Число слов должно быть от {PASSPHRASE_MIN_WORDS} до {PASSPHRASE_MAX_WORDS}, "
            f"получено: {opts.words}."
        )
    if not opts.separator:
        raise InvalidPassphraseError("Разделитель не может быть пустой строкой.")

    pool = _passphrase_pool(wordlist, opts.exclude_ambiguous)
    if not pool:
        raise InvalidPassphraseError("Словарь пуст после фильтрации неоднозначных слов.")
    if len(pool) < opts.words:
        raise InvalidPassphraseError(
            f"В словаре недостаточно слов ({len(pool)}); запрошено {opts.words}."
        )

    words = [_transform_word(secrets.choice(pool), opts.case) for _ in range(opts.words)]
    phrase = opts.separator.join(words)

    tail = ""
    if opts.add_digit:
        digits = _filter_charset(CHARS_DIGITS, opts.exclude_ambiguous)
        if digits:
            tail += secrets.choice(digits)
    if opts.add_symbol:
        symbols = _filter_charset(CHARS_SPECIAL, opts.exclude_ambiguous)
        if symbols:
            tail += secrets.choice(symbols)
    return phrase + tail


def passphrase_entropy_bits(wordlist: Sequence[str], options: PassphraseOptions | None = None) -> float:
    """Энтропия парольной фразы в битах (консервативная оценка по словарю).

    H = N_слов * log2(|словарь после фильтрации|).
    Разделители и «хвост» заметной надёжности не добавляют и
    консервативно не учитываются.
    """
    opts = options or PassphraseOptions()
    pool = _passphrase_pool(wordlist, opts.exclude_ambiguous)
    if not pool:
        return 0.0
    return opts.words * math.log2(len(pool))


# ---------------------------------------------------------------------------
# Словарь для парольных фраз (распространённые слова, только строчные).
# Чем больше словарь — тем выше стойкость фразы:  log2(|словарь|) бит
# энтропии на каждое слово. Список можно расширять/заменять.
# ---------------------------------------------------------------------------
DEFAULT_WORDLIST: Final[tuple[str, ...]] = (
    "about", "above", "accept", "acorn", "action", "active", "adapt", "admire",
    "advice", "agenda", "agent", "agree", "ahead", "alert", "alien", "alive",
    "allow", "almost", "alone", "along", "alpha", "alter", "amber", "anchor",
    "angel", "anger", "angle", "animal", "ankle", "annual", "another", "answer",
    "anthem", "apple", "april", "arcade", "arena", "arise", "armor", "arrow",
    "aspect", "asset", "atlas", "atom", "attack", "attempt", "attend", "attract",
    "august", "author", "autumn", "avail", "award", "aware", "axolotl", "badge",
    "balance", "balcony", "bamboo", "banana", "banner", "bargain", "barrel",
    "basket", "battle", "beach", "beacon", "bean", "beauty", "become", "before",
    "behave", "belief", "below", "bench", "benefit", "berry", "beside", "better",
    "between", "bicycle", "bird", "birth", "biscuit", "bison", "bitter", "black",
    "blade", "blank", "blast", "blend", "bless", "blind", "blink", "block",
    "bloom", "blossom", "blue", "board", "boat", "bold", "bonus", "book",
    "border", "borrow", "bottle", "bottom", "bounce", "brave", "bread", "break",
    "breath", "breeze", "brick", "bridge", "bright", "bring", "broad", "broken",
    "bronze", "broom", "brother", "brown", "brush", "budget", "build", "bullet",
    "bundle", "burden", "burst", "butter", "button", "buzz", "cabin", "cable",
    "cactus", "calm", "camel", "campus", "canal", "candle", "canoe", "canvas",
    "canyon", "captain", "caravan", "carbon", "cargo", "carpet", "carrot",
    "carry", "castle", "casual", "catch", "cattle", "cause", "cave", "ceiling",
    "celebrate", "celery", "cellar", "center", "cereal", "chain", "chair",
    "chalk", "chance", "change", "chapter", "charm", "chart", "chat", "cheap",
    "check", "cheese", "cherry", "chest", "chief", "child", "choose", "chorus",
    "cider", "cinema", "circle", "citizen", "citrus", "city", "civic", "claim",
    "clap", "class", "clay", "clean", "clear", "clever", "click", "client",
    "cliff", "climb", "clip", "closet", "cloud", "clover", "club", "clue",
    "coach", "coast", "cobra", "cocoa", "coffee", "coin", "cold", "color",
    "column", "comic", "common", "compass", "complex", "concert", "concrete",
    "connect", "consent", "constant", "contact", "contain", "content",
    "continent", "control", "cook", "copper", "corner", "correct", "cosmos",
    "cost", "cotton", "couch", "council", "count", "county", "couple",
    "courage", "course", "court", "cousin", "cover", "coyote", "crack",
    "craft", "crane", "crash", "crate", "crawl", "crazy", "cream", "create",
    "credit", "creek", "crew", "cricket", "crime", "crisp", "critic", "crop",
    "cross", "crowd", "crown", "crunch", "crystal", "cube", "culture",
    "curator", "curious", "curly", "curtain", "curve", "cushion", "custom",
    "cycle", "daily", "dance", "danger", "daring", "dash", "dawn", "dead",
    "deaf", "deal", "dear", "debate", "debt", "decade", "decide", "deep",
    "deer", "defend", "degree", "delay", "dense", "depth", "derive", "desert",
    "design", "desk", "detail", "detect", "device", "diamond", "diet",
    "differ", "digital", "dignity", "dim", "dinner", "dinosaur", "direct",
    "dirt", "discover", "dish", "dismiss", "distance", "distinct", "district",
    "divide", "doctor", "dog", "dollar", "dolphin", "domain", "donate",
    "donkey", "door", "double", "doubt", "dove", "dozen", "draft", "dragon",
    "drama", "draw", "dream", "dress", "drift", "drill", "drink", "drive",
    "drop", "drum", "duck", "dune", "during", "dutch", "duty", "dwarf",
    "dynamic", "eager", "eagle", "early", "earn", "earth", "effect", "effort",
    "egg", "eight", "either", "elbow", "elder", "elect", "elegant", "element",
    "elephant", "elevator", "elite", "else", "ember", "embrace", "emerald",
    "empty", "enable", "energy", "engage", "engine", "enjoy", "enormous",
    "enough", "enter", "entire", "entrance", "entry", "envelope", "equal",
    "equator", "equip", "eraser", "erosion", "error", "escape", "essay",
    "estate", "even", "event", "ever", "every", "evidence", "evil", "evolve",
    "exact", "examine", "example", "exceed", "excellent", "exchange", "excite",
    "excuse", "exhibit", "exist", "exit", "expand", "expect", "expense",
    "expert", "explain", "explore", "expose", "express", "extend", "extra",
    "extreme", "fabric", "face", "fact", "factor", "fade", "fail", "faint",
    "fair", "faith", "fall", "false", "fame", "family", "fancy", "farm",
    "fashion", "fast", "fatal", "father", "fault", "favor", "fear", "feather",
    "feature", "feed", "feel", "fellow", "female", "fence", "festival",
    "fetch", "fever", "fiber", "fiction", "field", "fierce", "fight", "figure",
    "file", "film", "filter", "final", "finance", "find", "fine", "finger",
    "finish", "fire", "firm", "first", "fish", "fist", "fit", "five", "fix",
    "flag", "flame", "flash", "flat", "flavor", "fleet", "flesh", "flight",
    "float", "flock", "floor", "flour", "flow", "flower", "fluid", "flush",
    "foam", "focus", "fog", "fold", "follow", "food", "foot", "force",
    "forest", "forget", "fork", "form", "fortune", "forward", "fossil",
    "found", "four", "fox", "frame", "free", "fresh", "friend", "frost",
    "fruit", "fuel", "full", "fun", "fund", "funny", "fur", "future", "gain",
    "galaxy", "gallery", "game", "gap", "garage", "garden", "garlic",
    "garment", "gas", "gate", "gather", "gauge", "general", "genius",
    "gentle", "genuine", "gesture", "ghost", "giant", "gift", "giraffe",
    "glacier", "glad", "glance", "glass", "global", "glory", "glow", "glue",
    "goal", "goat", "gold", "goose", "gossip", "govern", "grab", "grace",
    "grade", "grain", "grand", "grant", "grape", "graph", "grass", "grave",
    "gravel", "gray", "great", "green", "greet", "grid", "grief", "grin",
    "grind", "grip", "ground", "group", "grove", "grow", "guard", "guess",
    "guest", "guide", "guilt", "guitar", "gym"
    "habit", "half", "hall", "hammer", "hand", "handle", "happen", "happy",
    "harbor", "hard", "harsh", "harvest", "haste", "hatch", "hate", "haunt",
    "hazard", "head", "health", "heart", "heat", "heavy", "height", "help",
    "herb", "hero", "hide", "high", "hill", "hint", "history", "hobby",
    "hold", "hole", "hollow", "home", "honest", "honey", "hope", "horn",
    "horror", "horse", "hospital", "host", "hotel", "hour", "house", "huge",
    "human", "humor", "hundred", "hungry", "hunt", "hurry", "hurt", "husband",
    "hut", "hydrogen", "ice", "idea", "ideal", "identify", "ignore",
    "illegal", "image", "imagine", "impact", "imply", "important", "impose",
    "improve", "impulse", "include", "income", "increase", "indeed", "index",
    "indicate", "industry", "infant", "infinite", "inform", "initial",
    "inject", "injure", "inner", "innocent", "input", "inquire", "inside",
    "insight", "insist", "install", "insult", "insurance", "intact",
    "integer", "intend", "intense", "interest", "interior", "internal",
    "internet", "interval", "interview", "into", "invest", "invite",
    "involve", "iron", "island", "issue", "item", "ivory", "jacket",
    "jaguar", "jam", "jazz", "jelly", "jewel", "join", "joke", "journal",
    "joy", "judge", "juice", "jump", "jungle", "junior", "junk", "just",
    "kangaroo", "keen", "keep", "kettle", "key", "kick", "kid", "kind",
    "king", "kiss", "kitchen", "kite", "kitten", "knife", "knight", "knot",
    "know", "label", "lace", "lack", "ladder", "lady", "lagoon", "lake",
    "lamp", "land", "lane", "language", "large", "laser", "last", "late",
    "laugh", "launch", "lava", "law", "lawn", "layer", "lead", "leaf",
    "leak", "learn", "least", "leather", "leave", "lecture", "left", "leg",
    "legal", "legend", "leisure", "lemon", "lend", "length", "lens", "less",
    "lesson", "letter", "level", "library", "license", "lift", "light",
    "limit", "line", "link", "lion", "liquid", "list", "listen", "little",
    "live", "lizard", "load", "loan", "local", "locate", "lock", "logic",
    "logo", "long", "look", "loop", "loose", "loud", "lounge", "love",
    "low", "loyal", "luck", "lunar", "lunch", "lyric", "machine", "madam",
    "magazine", "magic", "magnet", "main", "major", "make", "mammal",
    "manage", "mango", "manner", "many", "map", "marble", "march", "margin",
    "marine", "market", "marriage", "mask", "mass", "master", "match",
    "material", "matter", "mature", "maximum", "maybe", "mayor", "meal",
    "measure", "meat", "mechanic", "medal", "media", "medium", "meeting",
    "melody", "melt", "member", "memory", "mentor", "menu", "mercy", "mere",
    "merry", "message", "metal", "method", "middle", "mighty", "mild",
    "milk", "mill", "million", "mind", "mine", "mineral", "minimum",
    "minor", "minute", "miracle", "mirror", "miss", "mission", "mist",
    "mix", "mobile", "modern", "modest", "molecule", "moment", "money",
    "monitor", "monkey", "month", "moon", "moral", "more", "morning",
    "mosquito", "mother", "motion", "mountain", "mouse", "mouth", "move",
    "movie", "much", "museum", "music", "must", "mystery", "myth", "nail",
    "naked", "name", "narrow", "nation", "nature", "navy", "near", "neat",
    "necessary", "neck", "need", "needle", "negative", "neighbor",
    "neither", "nerve", "nest", "net", "network", "neutral", "never",
    "new", "news", "next", "nice", "night", "nimble", "nine", "noble",
    "nobody", "noise", "normal", "north", "nose", "note", "nothing",
    "notice", "novel", "now", "nuclear", "number", "nurse", "nut", "oak",
    "object", "observe", "obtain", "obvious", "occasion", "ocean",
    "october", "offer", "office", "often", "oil", "okay", "old", "olive",
    "olympic", "onion", "online", "open", "operation", "opinion",
    "oppose", "option", "orange", "orbit", "orchard", "order", "ordinary",
    "organ", "origin", "other", "otter", "ounce", "out", "outdoor",
    "outer", "output", "outside", "oval", "oven", "over", "overall",
    "owe", "own", "oxygen", "oyster", "pace", "pack", "package", "page",
    "paid", "pain", "paint", "pair", "palm", "panda", "panel", "panic",
    "paper", "parade", "parallel", "parcel", "pardon", "parent", "park",
    "parrot", "part", "partner", "party", "pass", "passage", "passenger",
    "past", "paste", "patch", "path", "patient", "pattern", "pause",
    "paw", "pay", "peace", "peach", "peak", "peanut", "pear", "pearl",
    "pecan", "pebble", "pedal", "peel", "pen", "penalty", "pencil",
    "penny", "people", "pepper", "per", "percent", "perfect", "perform",
    "period", "permit", "person", "pet", "phone", "photo", "phrase",
    "physical", "piano", "pick", "picture", "piece", "pig", "pigeon",
    "pilot", "pin", "pine", "pink", "pioneer", "pipe", "pitch", "pivot",
    "pizza", "place", "plain", "plane", "planet", "plant", "plastic",
    "plate", "platform", "play", "please", "pleasure", "plenty", "plot",
    "plum", "plus", "pocket", "poem", "poet", "point", "polar", "pole",
    "police", "policy", "polish", "polite", "pond", "pony", "pool",
    "popular", "porch", "port", "portion", "position", "possible", "post",
    "pot", "potato", "pottery", "pouch", "pound", "pour", "power",
    "practice", "praise", "pray", "prey", "price", "pride", "primary",
    "prince", "print", "prison", "privacy", "private", "prize",
    "problem", "produce", "product", "profile", "profit", "program",
    "progress", "project", "promise", "promote", "proof", "proper",
    "property", "protect", "proud", "prove", "provide", "public",
    "pull", "pump", "punch", "pupil", "puppy", "purchase", "pure",
    "purple", "purpose", "push", "put", "puzzle", "pyramid", "quality",
    "quantity", "quarter", "queen", "question", "quick", "quiet", "quit",
    "quite", "quiz", "rabbit", "race", "radar", "radio", "rage", "rail",
    "rain", "raise", "ranch", "random", "range", "rapid", "rare", "rat",
    "rate", "rather", "raw", "reach", "react", "read", "ready", "real",
    "realize", "reason", "receive", "recent", "recipe", "record",
    "recover", "red", "reduce", "refer", "reflect", "refuse", "region",
    "register", "regular", "reject", "relate", "relax", "release",
    "remain", "remember", "remind", "remove", "rent", "repair", "repeat",
    "replace", "report", "require", "rescue", "research", "reserve",
    "resident", "resist", "respect", "respond", "rest", "restaurant",
    "result", "retain", "retire", "retreat", "return", "reveal",
    "review", "reward", "rhythm", "ribbon", "rice", "rich", "ride",
    "ridge", "rifle", "right", "rigid", "ring", "rinse", "riot", "rise",
    "risk", "river", "road", "roar", "roast", "rob", "rock", "rocket",
    "role", "roll", "romantic", "roof", "room", "root", "rope", "rose",
    "rough", "round", "route", "routine", "row", "royal", "rub",
    "rubber", "rude", "rug", "rugby", "ruin", "rule", "run", "rural",
    "rush", "rust", "sack", "sad", "safe", "safety", "sail", "salad",
    "salary", "sale", "salt", "same", "sample", "sand", "satisfy",
    "sauce", "save", "say", "scale", "scan", "scarce", "scare", "scarf",
    "scene", "scenery", "scent", "schedule", "scheme", "scholar",
    "school", "science", "scissors", "scope", "score", "scratch",
    "scream", "screen", "script", "sea", "search", "season", "seat",
    "second", "secret", "section", "secure", "seek", "seem", "select",
    "self", "sell", "semester", "seminar", "senior", "sense", "sentence",
    "separate", "sequence", "series", "serious", "serve", "service",
    "session", "set", "settle", "seven", "several", "shadow", "shake",
    "shall", "shape", "share", "sharp", "sheep", "sheet", "shelf",
    "shell", "shelter", "shield", "shift", "shine", "ship", "shirt",
    "shock", "shoe", "shoot", "shop", "short", "should", "shoulder",
    "shout", "show", "shower", "shrink", "shut", "sick", "side", "sight",
    "sign", "signal", "silence", "silk", "silly", "silver", "similar",
    "simple", "since", "sing", "single", "sink", "sister", "sit", "site",
    "situation", "six", "size", "ski", "skill", "skin", "sky", "slave",
    "sleep", "slice", "slide", "slight", "slim", "slip", "slogan",
    "slow", "small", "smart", "smell", "smile", "smoke", "smooth",
    "snack", "snake", "snow", "soak", "soap", "social", "society",
    "sock", "soft", "software", "soil", "solar", "soldier", "solid",
    "solution", "solve", "some", "someone", "something", "sometimes",
    "somewhere", "son", "song", "soon", "sore", "sorry", "sort",
    "sound", "soup", "source", "south", "space", "spare", "spark",
    "speak", "special", "specific", "speech", "speed", "spell", "spend",
    "spider", "spirit", "split", "spoil", "sponsor", "spoon", "sport",
    "spot", "spray", "spread", "spring", "spy", "square", "squeeze",
    "stable", "stage", "stair", "stamp", "stand", "standard", "star",
    "stare", "start", "state", "statement", "station", "status", "stay",
    "steady", "steal", "steam", "steel", "steep", "step", "stick",
    "sticky", "stiff", "still", "sting", "stock", "stone", "stop",
    "store", "storm", "story", "stove", "strategy", "stream", "street",
    "strength", "stress", "stretch", "strict", "strike", "string",
    "strip", "strong", "structure", "struggle", "study", "stuff",
    "style", "subject", "submit", "substance", "suburban", "subway",
    "succeed", "success", "such", "sudden", "suffer", "sugar",
    "suggest", "suit", "summer", "sun", "sunset", "super", "supply",
    "support", "suppose", "sure", "surface", "surf", "surprise",
    "surround", "survey", "survive", "suspect", "swallow", "swamp",
    "swan", "swap", "swear", "sweat", "sweep", "sweet", "swell",
    "swim", "swing", "switch", "symbol", "symptom",
    "system",
    "table", "tablet", "tackle", "taco", "tactics", "tail", "take",
    "tale", "talk", "tall", "tame", "tank", "tap", "tape", "target",
    "task", "taste", "tax", "taxi", "tea", "teach", "team", "tear",
    "technical", "technique", "technology", "television", "tell",
    "temper", "temperature", "temple", "temporary", "ten", "tender",
    "tennis", "tension", "tent", "term", "terminal", "terrain",
    "terror", "test", "text", "than", "thank", "that", "the", "theme",
    "then", "theory", "there", "thick", "thin", "thing", "think",
    "third", "this", "thorough", "those", "three", "throw", "thumb",
    "thunder", "ticket", "tide", "tiger", "tight", "time", "tin",
    "tiny", "tire", "tired", "title", "toast", "today", "together",
    "toilet", "token", "tomato", "tomorrow", "tone", "tongue",
    "tonight", "tool", "tooth", "top", "topic", "total", "touch",
    "tough", "tour", "tourist", "toward", "towel", "tower", "town",
    "toy", "track", "trade", "tradition", "traffic", "trail", "train",
    "transfer", "transform", "translate", "transport", "trap",
    "travel", "tray", "treat", "tree", "trend", "triangle", "tribe",
    "trick", "trip", "tropical", "trouble", "truck", "true", "truly",
    "trumpet", "trust", "truth", "try", "tube", "tune", "tunnel",
    "turkey", "turn", "turtle", "twelve", "twenty", "twice", "twin",
    "twist", "two", "typical", "ugly", "umbrella", "unable", "uncle",
    "under", "understand", "uniform", "union", "unique", "unit",
    "universe", "university", "unless", "until", "update", "upper",
    "upset", "urban", "urge", "use", "used", "useful", "user", "usual",
    "utility", "vacation", "valley", "valuable", "value", "van",
    "vanish", "vapor", "variety", "various", "vast", "vegetable",
    "venture", "venue", "verb", "verify", "very", "vessel", "veteran",
    "vibrant", "vice", "victim", "victory", "video", "view", "village",
    "vintage", "violin", "virtual", "virtue", "virus", "vision",
    "visit", "visual", "vital", "vivid", "vocabulary", "voice",
    "volcano", "volume", "volunteer", "vote", "voyage", "wage",
    "wagon", "wait", "wake", "walk", "wall", "walnut", "want", "warm",
    "warn", "wash", "waste", "watch", "water", "wave", "way", "weak",
    "wealth", "weapon", "wear", "weather", "weave", "web", "wedding",
    "week", "weigh", "welcome", "welfare", "well", "west", "wet",
    "whale", "what", "wheat", "wheel", "when", "where", "which",
    "while", "whisper", "white", "who", "whole", "why", "wide",
    "width", "wife", "wild", "will", "willing", "win", "wind",
    "window", "wine", "wing", "winner", "winter", "wire", "wisdom",
    "wise", "wish", "witch", "with", "withdraw", "within", "without",
    "witness", "wolf", "woman", "wonder", "wood", "word", "work",
    "world", "worry", "worse", "worst", "worth", "would", "wound",
    "wrap", "wrist", "write", "wrong", "yard", "year", "yellow",
    "yes", "yet", "yield", "you", "young", "your", "youth", "zebra",
    "zero", "zone", "zoo"
)


