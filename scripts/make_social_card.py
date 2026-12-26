#!/usr/bin/env python3
"""Generate the GitHub social-preview card (1280x640) for Pipeward.

Brand-consistent with the HTML report theme. Pure Pillow, no network. Run:

    python scripts/make_social_card.py

Writes docs/images/social-card.png. Upload it at
Settings -> General -> Social preview.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent.parent / "docs" / "images" / "social-card.png"

# Report palette.
BG = (16, 19, 26)
PANEL = (27, 32, 39)
INK = (232, 233, 237)
MUTE = (154, 164, 178)
BLUE = (79, 140, 201)
GREEN = (70, 167, 88)
ORANGE = (232, 136, 58)
RED = (229, 72, 77)

W, H = 1280, 640
SCALE = 2  # supersample for crisp text, then downscale
FONTS = Path("C:/Windows/Fonts")


def _font(name: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(str(FONTS / name), size * SCALE)


def _center(draw, xy, text, font, fill):
    x, y = xy
    x0b, t, r, b = draw.textbbox((0, 0), text, font=font)
    draw.text((x - (r - x0b) / 2, y - (t + b) / 2), text, font=font, fill=fill)


def main() -> None:
    img = Image.new("RGB", (W * SCALE, H * SCALE), BG)
    d = ImageDraw.Draw(img)
    s = SCALE

    # subtle top accent bar
    d.rectangle([0, 0, W * s, 8 * s], fill=BLUE)

    f_title = _font("segoeuib.ttf", 92)
    f_tag = _font("segoeui.ttf", 34)
    f_stat = _font("segoeuib.ttf", 52)
    f_label = _font("segoeui.ttf", 24)
    f_foot = _font("consola.ttf", 28)
    f_shield = _font("seguiemj.ttf", 84) if (FONTS / "seguiemj.ttf").exists() else f_title

    # Shield + wordmark
    try:
        d.text((96 * s, 92 * s), "\U0001f6e1\ufe0f", font=f_shield, fill=INK, embedded_color=True)
        title_x = 220
    except Exception:
        title_x = 96
    d.text((title_x * s, 104 * s), "Pipeward", font=f_title, fill=INK)

    d.text(
        (98 * s, 232 * s),
        "Find the CI/CD attack path before an attacker does.",
        font=f_tag,
        fill=INK,
    )
    d.text(
        (98 * s, 284 * s),
        "Static security analysis for GitHub Actions, GitLab CI, Jenkins,",
        font=f_tag,
        fill=MUTE,
    )
    d.text((98 * s, 326 * s), "Azure Pipelines and Forgejo/Gitea.", font=f_tag, fill=MUTE)

    # Stat tiles
    stats = [
        ("6", "CI systems", BLUE),
        ("1,041", "real files proven", GREEN),
        ("48", "checks", ORANGE),
        ("1", "runtime dependency", GREEN),
    ]
    tile_w, tile_h, gap = 260, 150, 24
    total = len(stats) * tile_w + (len(stats) - 1) * gap
    x0 = (W - total) // 2
    y0 = 420
    for i, (value, label, color) in enumerate(stats):
        x = x0 + i * (tile_w + gap)
        d.rounded_rectangle(
            [x * s, y0 * s, (x + tile_w) * s, (y0 + tile_h) * s], radius=16 * s, fill=PANEL
        )
        d.rounded_rectangle(
            [x * s, y0 * s, (x + 6) * s, (y0 + tile_h) * s],
            radius=3 * s,
            fill=color,
        )
        cx = x + tile_w / 2
        _center(d, (cx * s, (y0 + 58) * s), value, f_stat, INK)
        _center(d, (cx * s, (y0 + 112) * s), label, f_label, MUTE)

    _center(
        d,
        (W / 2 * s, 606 * s),
        "pip install pipeward   ·   pipeward scan .   ·   Apache-2.0   ·   100% offline",
        f_foot,
        MUTE,
    )

    img = img.resize((W, H), Image.LANCZOS)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    img.save(OUT)
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KiB)")


if __name__ == "__main__":
    main()
