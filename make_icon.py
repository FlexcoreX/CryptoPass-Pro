"""
make_icon.py — генерирует icon.ico для исполнительного файла.

Скрипт используется только при сборке (dev-инструмент), в exe не попадает.
Требует Pillow:  pip install pillow
Запуск: python make_icon.py
"""

from __future__ import annotations

from PIL import Image, ImageDraw

SIZE = 256
OUT = "icon.ico"

# Палитра
BG_TOP = (24, 28, 64, 255)
BG_BOTTOM = (12, 14, 32, 255)
GOLD = (255, 215, 0, 255)
GOLD_DARK = (212, 175, 55, 255)
KEYHOLE = (32, 34, 66, 255)


def _render() -> Image.Image:
    img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # Вертикальный градиент фона.
    for y in range(SIZE):
        t = y / (SIZE - 1)
        color = tuple(round(BG_TOP[i] + (BG_BOTTOM[i] - BG_TOP[i]) * t) for i in range(4))
        d.line([(0, y), (SIZE, y)], fill=color)
    # Скруглённые углы фона.
    d.rounded_rectangle([0, 0, SIZE - 1, SIZE - 1], radius=52, fill=None, outline=None)
    mask = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, SIZE - 1, SIZE - 1], radius=52, fill=255)
    img.putalpha(mask)

    # Дужка замка (верхняя дуга).
    d.arc([86, 58, 170, 142], start=180, end=360, fill=GOLD, width=26)

    # Корпус замка.
    d.rounded_rectangle([78, 116, 178, 196], radius=20, fill=GOLD)

    # Объём: тёмная полоса снизу-справа.
    d.rounded_rectangle([78, 146, 178, 196], radius=20, fill=GOLD_DARK)

    # Замочная скважина.
    d.rounded_rectangle([114, 132, 142, 176], radius=8, fill=KEYHOLE)

    return img


def main() -> None:
    sizes = [16, 24, 32, 48, 64, 128, 256]
    img = _render()
    # Pillow создаёт мультиразмерный .ico автоматически при списке sizes.
    img.save(OUT, format="ICO", sizes=[(s, s) for s in sizes])
    print(f"OK: создан {OUT} (размеры: {', '.join(map(str, sizes))} px)")


if __name__ == "__main__":
    main()
