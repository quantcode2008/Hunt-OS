#!/usr/bin/env python3
"""
Hunt OS - UI2 Build-Time Asset Pipeline
Generates & validates:
  1) Open-licensed subsetted fonts (SIL OFL 1.1): LiberationSans-Regular & LiberationMono-Regular
  2) Compressed Hunt Tokyo Night-Skyline Wallpaper PNG (`assets/wallpaper/hunt_tokyo.png`)
  3) Original Hunt Fox geometric vector emblem (`assets/icons/fox_emblem.svg`) + 41 red/white SVG icons
  4) Build-time pre-rasterized 4x-supersampled icon atlas (16, 24, 32, 48 px) -> `icon_atlas.zlib`
  5) Rust metadata & vector table (`kernel/src/gui/assets_manifest.rs`)
Enforces strict total asset budget <= 8 MiB (plus compact kernel `.rodata` budget).
"""

import json
import math
import os
import re
import shutil
import struct
import sys
import zlib
from pathlib import Path
from PIL import Image, ImageDraw
from fontTools.subset import Options, Subsetter
from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"
FONTS_DIR = ASSETS_DIR / "fonts"
ICONS_DIR = ASSETS_DIR / "icons"
WALL_DIR = ASSETS_DIR / "wallpaper"
GEN_DIR = ASSETS_DIR / "generated"
MANIFEST_RS = ROOT / "kernel/src/gui/assets_manifest.rs"
DESKTOP_CATALOG_JSON = ROOT / "userland/desktop_apps.json"

ATLAS_SIZES = [16, 24, 32, 48]
MAX_ASSET_BUDGET_BYTES = 8 * 1024 * 1024

RED_PRIMARY = "#E11D24"
RED_BRIGHT = "#FF2E38"
RED_DARK = "#8A0700"
WHITE = "#F4F4F5"

# Exact normalized [0..48] SVG vector lines for Hunt Fox Crest (origin: Hunt OS)
FOX_VECTOR_SEGMENTS = [
    # Outer diamond/head & pointed ears
    ((10, 6), (17, 17), RED_BRIGHT, 2.2),
    ((10, 6), (8, 22), RED_PRIMARY, 2.2),
    ((38, 6), (31, 17), RED_BRIGHT, 2.2),
    ((38, 6), (40, 22), RED_PRIMARY, 2.2),
    ((17, 17), (31, 17), RED_BRIGHT, 2.0),
    ((8, 22), (16, 35), RED_PRIMARY, 2.2),
    ((40, 22), (32, 35), RED_PRIMARY, 2.2),
    ((16, 35), (24, 42), RED_BRIGHT, 2.4),
    ((32, 35), (24, 42), RED_BRIGHT, 2.4),
    # Inner origami facets & glowing white/red brow lines
    ((10, 6), (24, 24), RED_PRIMARY, 1.6),
    ((38, 6), (24, 24), RED_PRIMARY, 1.6),
    ((8, 22), (24, 24), RED_PRIMARY, 1.5),
    ((40, 22), (24, 24), RED_PRIMARY, 1.5),
    ((24, 24), (24, 42), RED_DARK, 1.6),
    ((14, 24), (20, 27), WHITE, 2.0),
    ((34, 24), (28, 27), WHITE, 2.0),
    ((21, 36), (27, 36), WHITE, 1.8),
]


def build_fonts() -> list[tuple[str, int]]:
    FONTS_DIR.mkdir(parents=True, exist_ok=True)
    for lic_src in (
        Path("/usr/share/doc/fonts-liberation/copyright"),
        Path("/usr/share/doc/fonts-liberation2/copyright"),
    ):
        if lic_src.exists():
            shutil.copy2(lic_src, FONTS_DIR / "LICENSE-SIL-OFL-1.1.txt")
            break

    fonts = [
        (
            "LiberationSans-Regular.ttf",
            [
                "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
                "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
            ],
        ),
        (
            "LiberationMono-Regular.ttf",
            [
                "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
                "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
            ],
        ),
    ]
    out_sizes = []
    unicodes = list(range(0x20, 0x7F)) + [0xFFFD]
    for dst_name, src_candidates in fonts:
        dst_path = FONTS_DIR / dst_name
        src_path = next((p for p in src_candidates if Path(p).exists()), None)
        if src_path is not None:
            font = TTFont(src_path)
            opts = Options(hinting=False, legacy_kern=False, layout_features="*", name_IDs=[1, 2, 4, 6])
            sub = Subsetter(opts)
            sub.populate(unicodes=unicodes)
            sub.subset(font)
            font.save(dst_path)
        elif not dst_path.exists():
            raise FileNotFoundError(f"Missing font {dst_name} and no system Liberation font found")
        out_sizes.append((dst_name, dst_path.stat().st_size))
    return out_sizes


def build_wallpaper_png() -> int:
    """Create crisp compressed atmospheric Tokyo-skyline + crimson moon PNG wallpaper."""
    WALL_DIR.mkdir(parents=True, exist_ok=True)
    w, h = 960, 540
    img = Image.new("RGB", (w, h), (5, 5, 9))
    draw = ImageDraw.Draw(img)

    # Vertical night gradient
    for y in range(h):
        frac = 1.0 - (y / h)
        r = int(8 + 26 * (frac ** 1.7))
        g = int(5 + 8 * (frac ** 2.0))
        b = int(12 + 22 * (frac ** 1.6))
        draw.line([(0, y), (w, y)], fill=(r, g, b))

    # Crescent crimson moon + glow halos
    mx, my = int(w * 0.63), int(h * 0.27)
    for rad, col in [(68, (46, 10, 18)), (50, (82, 16, 26)), (38, (225, 34, 46))]:
        draw.ellipse([mx - rad, my - rad, mx + rad, my + rad], fill=col)
    draw.ellipse([mx - 22, my - 40, mx + 46, my + 28], fill=(18, 10, 18))

    # Skyline towers with crimson neon lit windows
    towers = [
        (42, 210, 96, 370),
        (110, 175, 162, 370),
        (172, 230, 230, 370),
        (248, 150, 315, 370),
        (330, 195, 396, 370),
        (418, 130, 488, 370),
        (510, 185, 578, 370),
        (600, 115, 675, 370),
        (690, 170, 762, 370),
        (778, 140, 860, 370),
        (875, 190, 945, 370),
    ]
    for idx, (x0, y0, x1, y1) in enumerate(towers):
        shade = 10 + (idx % 3) * 4
        draw.rectangle([x0, y0, x1, y1], fill=(shade, shade, shade + 6), outline=(55, 12, 18))
        for wy in range(y0 + 10, y1 - 8, 12):
            for wx in range(x0 + 6, x1 - 6, 10):
                if ((wx * 7 + wy * 13 + idx) % 11) < 3:
                    col = (210, 32, 42) if ((wx + wy) % 5 == 0) else (160, 170, 190)
                    draw.rectangle([wx, wy, wx + 4, wy + 5], fill=col)

    # Glass floor reflection plane + Hunt-OS subtle neon grid
    draw.rectangle([0, 370, w, h], fill=(6, 4, 8))
    for rx in range(0, w, 32):
        draw.line([(rx, 370), (w // 2 + (rx - w // 2) * 2, h)], fill=(45, 8, 14), width=1)
    for ry in range(374, h, 18):
        draw.line([(0, ry), (w, ry)], fill=(32, 6, 11), width=1)

    # Bonsai crimson silhouette on right glass sill
    bx, by = int(w * 0.80), 370
    draw.line([(bx, by), (bx - 12, by - 44), (bx - 30, by - 68)], fill=(40, 10, 14), width=5)
    draw.line([(bx - 10, by - 38), (bx + 22, by - 60)], fill=(40, 10, 14), width=4)
    for cx, cy, cr in [(bx - 34, by - 72, 22), (bx, by - 82, 24), (bx + 26, by - 64, 20)]:
        draw.ellipse([cx - cr, cy - cr // 2, cx + cr, cy + cr // 2], fill=(195, 22, 32))

    # Quantize to 128 colors (PLTE PNG) for ultra-crisp < 30 KiB embedded footprint + PNG lossless compression
    q_img = img.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.FLOYDSTEINBERG)
    out_png = WALL_DIR / "hunt_tokyo.png"
    q_img.save(out_png, format="PNG", optimize=True)
    return out_png.stat().st_size


def svg_wrap(body: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" '
        'width="48" height="48" fill="none">\n' + body + "\n</svg>\n"
    )


def define_spec_svgs() -> dict[str, tuple[str, list]]:
    """
    Returns ordered dict: name -> (svg_xml, primitives_list)
    Primitives supported by our build-time 4x4 SSAA SVG rasterizer:
      ("rect", x, y, w, h, rx, fill_hex, stroke_hex, stroke_w)
      ("circle", cx, cy, r, fill_hex, stroke_hex, stroke_w)
      ("poly", [(x,y), ...], fill_hex, stroke_hex, stroke_w, closed)
      ("line", x1, y1, x2, y2, stroke_hex, stroke_w)
    """
    specs: dict[str, list] = {}

    specs["fox_emblem"] = [
        ("line", x1, y1, x2, y2, col, sw) for (x1, y1), (x2, y2), col, sw in FOX_VECTOR_SEGMENTS
    ]
    specs["app_grid"] = [
        ("rect", 6 + c * 13, 6 + r * 13, 9, 9, 2, WHITE if (r + c) % 2 else RED_PRIMARY, None, 0)
        for r in range(3)
        for c in range(3)
    ]
    specs["monitor"] = [
        ("rect", 6, 8, 36, 24, 3, None, WHITE, 3.0),
        ("rect", 10, 12, 28, 16, 1, RED_DARK, RED_PRIMARY, 1.5),
        ("line", 24, 32, 24, 40, WHITE, 3.2),
        ("line", 14, 40, 34, 40, RED_PRIMARY, 3.2),
    ]
    specs["wifi"] = [
        ("circle", 24, 38, 3.2, RED_BRIGHT, None, 0),
        ("poly", [(16, 30), (20, 26), (24, 25), (28, 26), (32, 30)], None, WHITE, 3.0, False),
        ("poly", [(10, 23), (17, 17), (24, 16), (31, 17), (38, 23)], None, RED_PRIMARY, 3.0, False),
        ("poly", [(5, 16), (14, 9), (24, 8), (34, 9), (43, 16)], None, WHITE, 2.8, False),
    ]
    specs["bluetooth"] = [
        ("poly", [(24, 6), (24, 42), (35, 32), (13, 16)], None, WHITE, 3.0, False),
        ("poly", [(13, 32), (35, 16), (24, 6)], None, RED_PRIMARY, 3.0, False),
    ]
    specs["volume"] = [
        ("poly", [(7, 18), (15, 18), (25, 9), (25, 39), (15, 30), (7, 30)], WHITE, WHITE, 1.5, True),
        ("poly", [(31, 17), (35, 24), (31, 31)], None, RED_PRIMARY, 3.0, False),
        ("poly", [(36, 12), (42, 24), (36, 36)], None, RED_BRIGHT, 3.0, False),
    ]
    specs["battery"] = [
        ("rect", 6, 14, 32, 20, 3, None, WHITE, 3.0),
        ("rect", 39, 19, 4, 10, 1, WHITE, None, 0),
        ("rect", 10, 18, 20, 12, 1, RED_PRIMARY, None, 0),
    ]
    specs["shield"] = [
        ("poly", [(24, 5), (40, 11), (38, 28), (24, 43), (10, 28), (8, 11)], RED_DARK, WHITE, 2.8, True),
        ("poly", [(24, 12), (33, 16), (31, 27), (24, 36), (17, 27), (15, 16)], RED_PRIMARY, None, 0, True),
    ]
    specs["lock"] = [
        ("poly", [(15, 21), (15, 12), (20, 7), (28, 7), (33, 12), (33, 21)], None, WHITE, 3.2, False),
        ("rect", 10, 21, 28, 20, 4, RED_PRIMARY, WHITE, 2.2),
        ("circle", 24, 31, 3.2, WHITE, None, 0),
    ]
    specs["camera_off"] = [
        ("rect", 6, 14, 26, 20, 3, None, WHITE, 2.8),
        ("poly", [(32, 19), (42, 14), (42, 34), (32, 29)], None, WHITE, 2.6, True),
        ("circle", 19, 24, 5.5, None, WHITE, 2.4),
        ("line", 7, 40, 41, 8, RED_BRIGHT, 3.6),
    ]
    specs["mic_off"] = [
        ("rect", 18, 7, 12, 20, 6, None, WHITE, 2.8),
        ("poly", [(12, 24), (16, 32), (24, 34), (32, 32), (36, 24)], None, WHITE, 2.8, False),
        ("line", 24, 34, 24, 42, WHITE, 2.8),
        ("line", 8, 40, 40, 8, RED_BRIGHT, 3.6),
    ]
    specs["persona"] = [
        ("circle", 24, 17, 7.5, WHITE, RED_PRIMARY, 2.0),
        ("poly", [(10, 41), (13, 30), (24, 27), (35, 30), (38, 41)], RED_PRIMARY, WHITE, 2.4, True),
    ]
    specs["home"] = [
        ("poly", [(6, 23), (24, 7), (42, 23)], None, RED_BRIGHT, 3.4, False),
        ("poly", [(12, 21), (12, 40), (36, 40), (36, 21)], None, WHITE, 2.8, False),
        ("rect", 20, 29, 8, 11, 1, RED_PRIMARY, None, 0),
    ]
    specs["trash"] = [
        ("line", 10, 12, 38, 12, RED_BRIGHT, 3.0),
        ("rect", 18, 7, 12, 5, 1, WHITE, None, 0),
        ("poly", [(13, 12), (16, 41), (32, 41), (35, 12)], None, WHITE, 2.8, True),
        ("line", 21, 18, 21, 35, RED_PRIMARY, 2.2),
        ("line", 27, 18, 27, 35, RED_PRIMARY, 2.2),
    ]
    specs["terminal"] = [
        ("rect", 6, 9, 36, 30, 4, None, RED_PRIMARY, 2.8),
        ("poly", [(13, 18), (21, 24), (13, 30)], None, WHITE, 3.0, False),
        ("line", 24, 30, 34, 30, RED_BRIGHT, 3.0),
    ]
    specs["browser"] = [
        ("circle", 24, 24, 17, None, WHITE, 2.8),
        ("poly", [(24, 7), (17, 24), (24, 41)], None, RED_PRIMARY, 2.2, False),
        ("poly", [(24, 7), (31, 24), (24, 41)], None, RED_PRIMARY, 2.2, False),
        ("line", 8, 19, 40, 19, WHITE, 2.0),
        ("line", 8, 29, 40, 29, WHITE, 2.0),
    ]
    specs["files"] = [
        ("poly", [(6, 12), (19, 12), (23, 16), (42, 16), (42, 38), (6, 38)], None, WHITE, 2.8, True),
        ("rect", 10, 21, 28, 13, 2, RED_PRIMARY, None, 0),
    ]
    specs["settings"] = [
        ("circle", 24, 24, 11, None, WHITE, 3.2),
        ("circle", 24, 24, 4.5, RED_PRIMARY, None, 0),
        ("line", 24, 6, 24, 12, RED_BRIGHT, 3.4),
        ("line", 24, 36, 24, 42, RED_BRIGHT, 3.4),
        ("line", 6, 24, 12, 24, RED_BRIGHT, 3.4),
        ("line", 36, 24, 42, 24, RED_BRIGHT, 3.4),
        ("line", 11, 11, 16, 16, WHITE, 3.0),
        ("line", 32, 32, 37, 37, WHITE, 3.0),
        ("line", 37, 11, 32, 16, WHITE, 3.0),
        ("line", 16, 32, 11, 37, WHITE, 3.0),
    ]
    specs["tor_browser"] = [
        ("circle", 24, 27, 14, None, RED_PRIMARY, 2.8),
        ("circle", 24, 27, 8, None, WHITE, 2.4),
        ("circle", 24, 27, 3.2, RED_BRIGHT, None, 0),
        ("poly", [(24, 6), (20, 14), (28, 14)], WHITE, None, 0, True),
    ]
    specs["hunt_vpn"] = [
        ("poly", [(24, 6), (39, 12), (37, 29), (24, 42), (11, 29), (9, 12)], None, RED_BRIGHT, 2.8, True),
        ("poly", [(16, 24), (22, 30), (33, 18)], None, WHITE, 3.2, False),
    ]
    specs["packet_viewer"] = [
        ("rect", 8, 28, 6, 12, 1, WHITE, None, 0),
        ("rect", 17, 21, 6, 19, 1, RED_PRIMARY, None, 0),
        ("rect", 26, 14, 6, 26, 1, WHITE, None, 0),
        ("rect", 35, 8, 6, 32, 1, RED_BRIGHT, None, 0),
    ]
    specs["hex_editor"] = [
        ("rect", 8 + c * 12, 8 + r * 12, 8, 8, 1, RED_PRIMARY if (r == 0 and c == 0) else WHITE, None, 0)
        for r in range(3)
        for c in range(3)
    ]
    specs["disassembler"] = [
        ("rect", 13, 13, 22, 22, 3, RED_DARK, WHITE, 2.6),
        ("rect", 19, 19, 10, 10, 1, RED_BRIGHT, None, 0),
        ("line", 18, 6, 18, 13, RED_PRIMARY, 2.6),
        ("line", 30, 6, 30, 13, RED_PRIMARY, 2.6),
        ("line", 18, 35, 18, 42, RED_PRIMARY, 2.6),
        ("line", 30, 35, 30, 42, RED_PRIMARY, 2.6),
        ("line", 6, 18, 13, 18, WHITE, 2.6),
        ("line", 6, 30, 13, 30, WHITE, 2.6),
        ("line", 35, 18, 42, 18, WHITE, 2.6),
        ("line", 35, 30, 42, 30, WHITE, 2.6),
    ]
    specs["notes"] = [
        ("rect", 11, 7, 26, 34, 3, None, WHITE, 2.6),
        ("line", 16, 16, 32, 16, RED_BRIGHT, 2.6),
        ("line", 16, 24, 32, 24, WHITE, 2.4),
        ("line", 16, 32, 27, 32, WHITE, 2.4),
    ]
    specs["persona_switcher"] = [
        ("circle", 17, 16, 5.5, WHITE, None, 0),
        ("circle", 31, 16, 5.5, RED_BRIGHT, None, 0),
        ("poly", [(7, 39), (10, 27), (24, 27), (26, 39)], None, WHITE, 2.6, True),
        ("poly", [(22, 39), (24, 27), (38, 27), (41, 39)], RED_PRIMARY, WHITE, 2.0, True),
    ]
    specs["media_player"] = [
        ("poly", [(13, 9), (39, 24), (13, 39)], RED_PRIMARY, WHITE, 2.4, True),
    ]
    specs["chat"] = [
        ("rect", 7, 9, 34, 24, 5, None, RED_PRIMARY, 2.8),
        ("poly", [(14, 33), (12, 42), (24, 33)], RED_PRIMARY, RED_PRIMARY, 2.0, True),
        ("circle", 16, 21, 2.4, WHITE, None, 0),
        ("circle", 24, 21, 2.4, WHITE, None, 0),
        ("circle", 32, 21, 2.4, WHITE, None, 0),
    ]
    specs["power"] = [
        ("poly", [(15, 13), (9, 21), (10, 32), (17, 39), (24, 41), (31, 39), (38, 32), (39, 21), (33, 13)], None, RED_BRIGHT, 3.2, False),
        ("line", 24, 7, 24, 24, WHITE, 3.4),
    ]
    specs["restart"] = [
        ("poly", [(34, 15), (27, 9), (16, 11), (10, 20), (11, 31), (19, 38), (30, 38), (38, 30)], None, WHITE, 3.0, False),
        ("poly", [(29, 7), (38, 15), (29, 20)], RED_BRIGHT, None, 0, True),
    ]
    specs["back"] = [
        ("line", 37, 24, 11, 24, WHITE, 3.2),
        ("poly", [(22, 12), (11, 24), (22, 36)], None, RED_BRIGHT, 3.2, False),
    ]
    specs["forward"] = [
        ("line", 11, 24, 37, 24, WHITE, 3.2),
        ("poly", [(26, 12), (37, 24), (26, 36)], None, RED_BRIGHT, 3.2, False),
    ]
    specs["reload"] = [
        ("poly", [(36, 16), (29, 10), (17, 11), (10, 20), (11, 31), (20, 38), (32, 36)], None, WHITE, 3.0, False),
        ("poly", [(31, 9), (39, 17), (29, 21)], RED_PRIMARY, None, 0, True),
    ]
    specs["plus"] = [
        ("line", 24, 10, 24, 38, WHITE, 3.4),
        ("line", 10, 24, 38, 24, RED_BRIGHT, 3.4),
    ]
    specs["close"] = [
        ("line", 12, 12, 36, 36, RED_BRIGHT, 3.4),
        ("line", 36, 12, 12, 36, WHITE, 3.4),
    ]
    specs["search"] = [
        ("circle", 20, 20, 11, None, WHITE, 3.0),
        ("line", 29, 29, 40, 40, RED_BRIGHT, 3.8),
    ]
    specs["play"] = [("poly", [(14, 10), (38, 24), (14, 38)], WHITE, None, 0, True)]
    specs["pause"] = [
        ("rect", 13, 10, 7, 28, 1, WHITE, None, 0),
        ("rect", 28, 10, 7, 28, 1, RED_PRIMARY, None, 0),
    ]
    specs["prev_track"] = [
        ("rect", 11, 12, 5, 24, 1, RED_PRIMARY, None, 0),
        ("poly", [(37, 11), (18, 24), (37, 37)], WHITE, None, 0, True),
    ]
    specs["next_track"] = [
        ("poly", [(11, 11), (30, 24), (11, 37)], WHITE, None, 0, True),
        ("rect", 32, 12, 5, 24, 1, RED_PRIMARY, None, 0),
    ]
    specs["privacy"] = [
        ("poly", [(14, 21), (14, 13), (19, 8), (29, 8), (34, 13), (34, 21)], None, WHITE, 3.0, False),
        ("rect", 10, 21, 28, 19, 4, RED_DARK, RED_BRIGHT, 2.4),
        ("circle", 24, 30, 3.0, WHITE, None, 0),
    ]
    specs["security"] = [
        ("poly", [(24, 6), (39, 12), (37, 29), (24, 42), (11, 29), (9, 12)], RED_PRIMARY, WHITE, 2.4, True),
        ("poly", [(17, 24), (22, 29), (32, 18)], None, WHITE, 3.2, False),
    ]
    specs["docs"] = [
        ("poly", [(12, 7), (29, 7), (36, 14), (36, 41), (12, 41)], None, WHITE, 2.6, True),
        ("rect", 16, 16, 15, 4, 1, RED_BRIGHT, None, 0),
        ("line", 16, 26, 31, 26, WHITE, 2.4),
        ("line", 16, 33, 27, 33, WHITE, 2.4),
    ]
    return specs


def hex_to_rgba(h: str) -> tuple[int, int, int, int]:
    h = h.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 255)


def write_svg_and_rasterize_tile(name: str, prims: list, size: int) -> Image.Image:
    """Write SVG XML (for 48x48 reference) and render via 4x supersampled rasterization."""
    ss = size * 4
    scale = ss / 48.0
    img = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    svg_lines = []
    for p in prims:
        kind = p[0]
        if kind == "rect":
            _, x, y, w, h, rx, fill_h, stroke_h, sw = p
            fill = hex_to_rgba(fill_h) if fill_h else None
            outline = hex_to_rgba(stroke_h) if stroke_h else None
            draw.rounded_rectangle(
                [x * scale, y * scale, (x + w) * scale, (y + h) * scale],
                radius=max(1, int(round(rx * scale))),
                fill=fill,
                outline=outline,
                width=max(1, int(round(sw * scale))) if outline else 0,
            )
            f_attr = f'fill="{fill_h}"' if fill_h else 'fill="none"'
            s_attr = f' stroke="{stroke_h}" stroke-width="{sw}"' if stroke_h else ""
            svg_lines.append(f'  <rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" {f_attr}{s_attr}/>')
        elif kind == "circle":
            _, cx, cy, r, fill_h, stroke_h, sw = p
            fill = hex_to_rgba(fill_h) if fill_h else None
            outline = hex_to_rgba(stroke_h) if stroke_h else None
            draw.ellipse(
                [(cx - r) * scale, (cy - r) * scale, (cx + r) * scale, (cy + r) * scale],
                fill=fill,
                outline=outline,
                width=max(1, int(round(sw * scale))) if outline else 0,
            )
            f_attr = f'fill="{fill_h}"' if fill_h else 'fill="none"'
            s_attr = f' stroke="{stroke_h}" stroke-width="{sw}"' if stroke_h else ""
            svg_lines.append(f'  <circle cx="{cx}" cy="{cy}" r="{r}" {f_attr}{s_attr}/>')
        elif kind == "line":
            _, x1, y1, x2, y2, stroke_h, sw = p
            draw.line(
                [(x1 * scale, y1 * scale), (x2 * scale, y2 * scale)],
                fill=hex_to_rgba(stroke_h),
                width=max(1, int(round(sw * scale))),
            )
            svg_lines.append(
                f'  <line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{stroke_h}" stroke-width="{sw}" stroke-linecap="round"/>'
            )
        elif kind == "poly":
            _, pts, fill_h, stroke_h, sw, closed = p
            spts = [(x * scale, y * scale) for (x, y) in pts]
            if closed and fill_h:
                draw.polygon(spts, fill=hex_to_rgba(fill_h))
            if stroke_h:
                loop = spts + [spts[0]] if closed else spts
                draw.line(loop, fill=hex_to_rgba(stroke_h), width=max(1, int(round(sw * scale))), joint="curve")
            pts_str = " ".join(f"{x},{y}" for (x, y) in pts)
            tag = "polygon" if closed else "polyline"
            f_attr = f'fill="{fill_h}"' if (closed and fill_h) else 'fill="none"'
            s_attr = f' stroke="{stroke_h}" stroke-width="{sw}" stroke-linejoin="round" stroke-linecap="round"' if stroke_h else ""
            svg_lines.append(f'  <{tag} points="{pts_str}" {f_attr}{s_attr}/>')

    if size == 48:
        (ICONS_DIR / f"{name}.svg").write_text(svg_wrap("\n".join(svg_lines)), encoding="utf-8")

    # Downsample 4x SSAA cleanly with Lanczos anti-aliasing into target square RGBA tile
    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> int:
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    GEN_DIR.mkdir(parents=True, exist_ok=True)

    font_sizes = build_fonts()
    wall_size = build_wallpaper_png()
    specs = define_spec_svgs()

    # Store tiled atlas as a single 48-px-wide RGBA PNG (`assets/generated/icon_atlas.png`) so it reuses
    # Hunt OS's `no_std` PNG decoder AND achieves PNG Sub/Paeth row-filtered compression.
    total_rows = sum(sz for sz in ATLAS_SIZES) * len(specs)
    atlas_img = Image.new("RGBA", (48, total_rows), (0, 0, 0, 0))
    offsets = []  # per icon: [(y_row, size) for 16,24,32,48]
    cur_y = 0
    for name, prims in specs.items():
        per_sz = []
        for sz in ATLAS_SIZES:
            tile = write_svg_and_rasterize_tile(name, prims, sz)
            atlas_img.paste(tile, (0, cur_y))
            per_sz.append((cur_y * 48, sz * sz, cur_y, sz))
            cur_y += sz
        offsets.append((name, per_sz))

    atlas_path = GEN_DIR / "icon_atlas.png"
    atlas_q = atlas_img.quantize(colors=64, method=Image.Quantize.FASTOCTREE)
    atlas_q.save(atlas_path, format="PNG", optimize=True)
    atlas_png_bytes = atlas_path.stat().st_size

    svg_total = sum(p.stat().st_size for p in ICONS_DIR.glob("*.svg"))
    lic_size = (FONTS_DIR / "LICENSE-SIL-OFL-1.1.txt").stat().st_size if (FONTS_DIR / "LICENSE-SIL-OFL-1.1.txt").exists() else 0
    total_embedded = sum(sz for _, sz in font_sizes) + wall_size + atlas_png_bytes
    total_repo_assets = total_embedded + svg_total + lic_size

    # Emit kernel/src/gui/assets_manifest.rs (pure data + consts, 0 unsafe)
    fox_vec_entries = []
    for (x1, y1), (x2, y2), col_hex, _sw in FOX_VECTOR_SEGMENTS:
        r, g, b, a = hex_to_rgba(col_hex)
        col_u32 = (a << 24) | (r << 16) | (g << 8) | b
        fox_vec_entries.append(f"    ({x1}, {y1}, {x2}, {y2}, 0x{col_u32:08X}),")

    enum_variants = []
    name_entries = []
    table_entries = []
    for idx, (name, per_sz) in enumerate(offsets):
        pascal = "".join(part.capitalize() for part in name.split("_"))
        enum_variants.append(f"    {pascal} = {idx},")
        name_entries.append(f'    "{name}",')
        sz_str = ", ".join(f"({y_row}, {sz})" for _, _, y_row, sz in per_sz)
        table_entries.append(f"    [{sz_str}], // {name}")

    rs = f"""// @generated by tools/build_assets.py — DO NOT EDIT BY HAND.
pub const ASSET_BUDGET_BYTES: usize = {MAX_ASSET_BUDGET_BYTES};
pub const TOTAL_EMBEDDED_ASSET_BYTES: usize = {total_embedded};
pub const TOTAL_REPO_ASSET_BYTES: usize = {total_repo_assets};
pub const ATLAS_WIDTH: usize = 48;
pub const ATLAS_HEIGHT: usize = {total_rows};
pub const ATLAS_RAW_PIXELS: usize = ATLAS_WIDTH * ATLAS_HEIGHT;
pub const ATLAS_SIZES: [usize; 4] = [16, 24, 32, 48];
pub const SPEC_ICON_COUNT: usize = {len(offsets)};

pub static FONT_UI_SANS_TTF: &[u8] = include_bytes!("../../../assets/fonts/LiberationSans-Regular.ttf");
pub static FONT_TERM_MONO_TTF: &[u8] = include_bytes!("../../../assets/fonts/LiberationMono-Regular.ttf");
pub static WALLPAPER_TOKYO_PNG: &[u8] = include_bytes!("../../../assets/wallpaper/hunt_tokyo.png");
pub static ICON_ATLAS_PNG: &[u8] = include_bytes!("../../../assets/generated/icon_atlas.png");

/// Original Hunt Fox Vector Crest segments in `[0..48]` normalized space: `(x1, y1, x2, y2, argb)`.
pub const FOX_VECTOR_SEGMENTS: [(i16, i16, i16, i16, u32); {len(fox_vec_entries)}] = [
{chr(10).join(fox_vec_entries)}
];

#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecIconId {{
{chr(10).join(enum_variants)}
}}

pub const SPEC_ICON_NAMES: [&str; {len(offsets)}] = [
{chr(10).join(name_entries)}
];

/// Per-icon slice metadata `[16, 24, 32, 48]`: `(start_row_in_48px_sheet, icon_size)`.
pub const ICON_ATLAS_ENTRIES: [[(usize, usize); 4]; {len(offsets)}] = [
{chr(10).join(table_entries)}
];
"""

    catalog = json.loads(DESKTOP_CATALOG_JSON.read_text(encoding="utf-8"))
    left_dock_rows = []
    for item in catalog["left_dock"]:
        backed = "true" if item.get("backed", False) else "false"
        active = "true" if item.get("default_active", False) else "false"
        left_dock_rows.append(
            f'    DockManifestEntry {{ id: "{item["id"]}", label: "{item["label"]}", icon: "{item["icon"]}", action: "{item["action"]}", backed: {backed}, default_active: {active} }},'
        )
    bottom_dock_rows = []
    for item in catalog["bottom_dock"]:
        backed = "true" if item.get("backed", False) else "false"
        bottom_dock_rows.append(
            f'    DockManifestEntry {{ id: "{item["id"]}", label: "{item["label"]}", icon: "{item["icon"]}", action: "{item["action"]}", backed: {backed}, default_active: false }},'
        )
    cat_rows = []
    for item in catalog["categories"]:
        cat_rows.append(
            f'    CategoryManifestEntry {{ id: "{item["id"]}", label: "{item["label"]}", icon: "{item["icon"]}" }},'
        )
    app_rows = []
    for item in catalog["apps"]:
        backed = "true" if item.get("backed", False) else "false"
        app_rows.append(
            f'    AppManifestEntry {{ id: "{item["id"]}", name: "{item["name"]}", category: "{item["category"]}", icon: "{item["icon"]}", caps: "{item["caps"]}", status: "{item["status"]}", keywords: "{item["keywords"]}", backed: {backed} }},'
        )

    rs += f"""
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DockManifestEntry {{
    pub id: &'static str,
    pub label: &'static str,
    pub icon: &'static str,
    pub action: &'static str,
    pub backed: bool,
    pub default_active: bool,
}}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CategoryManifestEntry {{
    pub id: &'static str,
    pub label: &'static str,
    pub icon: &'static str,
}}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppManifestEntry {{
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub icon: &'static str,
    pub caps: &'static str,
    pub status: &'static str,
    pub keywords: &'static str,
    pub backed: bool,
}}

pub const LEFT_DOCK_MANIFEST: [DockManifestEntry; {len(left_dock_rows)}] = [
{chr(10).join(left_dock_rows)}
];

pub const BOTTOM_DOCK_MANIFEST: [DockManifestEntry; {len(bottom_dock_rows)}] = [
{chr(10).join(bottom_dock_rows)}
];

pub const LAUNCHER_CATEGORIES: [CategoryManifestEntry; {len(cat_rows)}] = [
{chr(10).join(cat_rows)}
];

pub const LAUNCHER_APPS: [AppManifestEntry; {len(app_rows)}] = [
{chr(10).join(app_rows)}
];
"""
    MANIFEST_RS.write_text(rs, encoding="utf-8")

    print(f"[ASSETS] Fonts: {font_sizes}")
    print(f"[ASSETS] Wallpaper PNG (960x540 PLTE): {wall_size} B ({wall_size/1024:.1f} KiB)")
    print(f"[ASSETS] Icon SVGs: {len(offsets)} files ({svg_total} B)")
    print(f"[ASSETS] Pre-rasterized Icon Atlas (48x{total_rows} PNG, 16/24/32/48): png={atlas_png_bytes} B ({atlas_png_bytes/1024:.1f} KiB)")
    print(f"[ASSETS] Total embedded bytes: {total_embedded} B ({total_embedded/1024:.1f} KiB) | Total repo assets: {total_repo_assets} B ({total_repo_assets/1024:.1f} KiB) / 8 MiB budget")
    assert total_repo_assets <= MAX_ASSET_BUDGET_BYTES, "Asset budget 8 MB exceeded!"
    return 0


if __name__ == "__main__":
    sys.exit(main())
