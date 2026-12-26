#!/usr/bin/env python3
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from fw_defs import (
    CLUT_BASE_OFF,
    ROOT,
    STOCK_APP,
    build_minolta_hc_v2_day_clut,
    clut_to_rgb,
    get_self_contained_night_cluts,
)

OUT_PATH = ROOT / "mockups" / "minolta_themes.png"

FONT_BOLD_CANDIDATES = [
    "/usr/share/fonts/google-droid-sans-fonts/DroidSans-Bold.ttf",
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono-Bold.ttf",
]
FONT_REG_CANDIDATES = [
    "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf",
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
]
FONT_MONO_CANDIDATES = [
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
    "/usr/share/fonts/google-noto-vf/NotoSansMono[wght].ttf",
]


def load_font(candidates: list[str], size: int) -> ImageFont.ImageFont:
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default(size=size)


def palette_to_hex(pal_bytes: bytes) -> list[str]:
    out = []
    for i in range(16):
        _, r, g, b = clut_to_rgb(pal_bytes[i * 4 : i * 4 + 4])
        out.append(f"#{r:02X}{g:02X}{b:02X}")
    return out


def load_theme_palettes(stock_app: bytes, mode: str) -> dict[int, list[str]]:
    pals = {}
    night_cluts = get_self_contained_night_cluts() if mode == "amber" else None
    for pal_id in (0, 2, 5, 6, 8, 9):
        if mode == "stock":
            raw = stock_app[CLUT_BASE_OFF + pal_id * 64 : CLUT_BASE_OFF + (pal_id + 1) * 64]
        elif mode == "hc_v2":
            raw = build_minolta_hc_v2_day_clut(pal_id, stock_app)
        elif mode == "amber":
            raw = night_cluts[pal_id]
        else:
            raise ValueError(f"Unknown mode: {mode}")
        pals[pal_id] = palette_to_hex(raw)
    return pals


def hex_rgba(hex_color: str, alpha: int) -> tuple[int, int, int, int]:
    h = hex_color.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), alpha)


def draw_menu_card(d: ImageDraw.ImageDraw, lx: int, ly: int, lw: int, lh: int, pals: dict[int, list[str]], fonts: dict, ver_label: str) -> None:
    p_rec = pals[5]
    p_play = pals[6]
    p_setup = pals[8]
    p_cust = pals[9]

    d.rectangle([lx, ly, lx + lw, ly + lh], fill=p_rec[2], outline=p_rec[5], width=1)

    tab_h = 34
    d.rectangle([lx, ly, lx + lw, ly + tab_h], fill=p_rec[1])
    tabs = [
        ("REC", p_rec[13]),
        ("PLAY", p_play[13]),
        ("CUST", p_cust[13]),
        ("SETUP", p_setup[13]),
    ]
    tw = lw // len(tabs)
    for i, (label, accent) in enumerate(tabs):
        tx0 = lx + i * tw
        tx1 = tx0 + tw if i < len(tabs) - 1 else lx + lw
        if i == 0:
            d.rectangle([tx0, ly, tx1, ly + tab_h], fill=p_rec[3])
            d.rectangle([tx0, ly + tab_h - 3, tx1, ly + tab_h], fill=accent)
            tc = p_rec[10]
        else:
            d.rectangle([tx0, ly + tab_h - 2, tx1, ly + tab_h], fill=accent)
            tc = p_rec[7]
        tb = d.textbbox((0, 0), label, font=fonts["tab"])
        d.text((tx0 + (tx1 - tx0 - (tb[2] - tb[0])) // 2, ly + 8), label, fill=tc, font=fonts["tab"])

    rows = [
        ("Image size", "L  3008x2000"),
        ("Quality", "Fine (X.Fine*)"),
        ("Color mode", "Natural"),
        ("Sharpness", "0"),
        ("Contrast", "0"),
    ]
    py0 = ly + tab_h + 6
    py1 = ly + lh - 26
    d.rectangle([lx + 6, py0, lx + lw - 6, py1], fill=p_rec[3])
    rh = (py1 - py0) // len(rows)
    for i, (name, val) in enumerate(rows):
        ry0 = py0 + i * rh
        ry1 = ry0 + rh
        if i == 1:
            d.rectangle([lx + 8, ry0 + 2, lx + lw - 8, ry1 - 2], fill=p_rec[13])
            tc, vc = p_rec[10], p_rec[11]
        else:
            tc, vc = p_rec[10], p_rec[11]
            if i < len(rows) - 1:
                d.line([(lx + 12, ry1), (lx + lw - 12, ry1)], fill=p_rec[4], width=1)
        d.text((lx + 16, ry0 + 8), name, fill=tc, font=fonts["row_b"] if i == 1 else fonts["row"])
        vb = d.textbbox((0, 0), val, font=fonts["row_b"] if i == 1 else fonts["row"])
        d.text((lx + lw - 18 - (vb[2] - vb[0]), ry0 + 8), val, fill=vc, font=fonts["row_b"] if i == 1 else fonts["row"])

    fy0 = ly + lh - 24
    d.rectangle([lx, fy0, lx + lw, ly + lh], fill=p_rec[1])
    d.text((lx + 10, fy0 + 5), ver_label, fill=p_rec[8], font=fonts["foot"])
    d.text((lx + lw - 70, fy0 + 5), "[OK] Set", fill=p_rec[11], font=fonts["foot"])


def draw_info_card(d: ImageDraw.ImageDraw, lx: int, ly: int, lw: int, lh: int, p0: list[str], fonts: dict) -> None:
    d.rectangle([lx, ly, lx + lw, ly + lh], fill=p0[14], outline=p0[4], width=1)
    d.rectangle([lx, ly, lx + lw, ly + 28], fill=p0[13])
    d.text((lx + 10, ly + 6), "P   AWB   ISO 400", fill=p0[10], font=fonts["tab"])
    d.text((lx + lw - 78, ly + 6), "RAW+F", fill=p0[12], font=fonts["tab"])

    d.rectangle([lx + 10, ly + 38, lx + lw - 10, ly + 108], fill=p0[11], outline=p0[4], width=1)
    d.text((lx + 22, ly + 52), "1/250", fill=p0[10], font=fonts["big"])
    d.text((lx + 150, ly + 52), "F5.6", fill=p0[12], font=fonts["big"])
    d.text((lx + lw - 82, ly + 58), "EV +0.3", fill=p0[15], font=fonts["row_b"])

    d.line([(lx + 14, ly + 122), (lx + lw - 14, ly + 122)], fill=p0[4], width=1)
    d.text((lx + 14, ly + 132), "Exp:  -3..-2..-1..0..+1..+2..+3", fill=p0[8], font=fonts["foot"])
    d.rectangle([lx + 154, ly + 154, lx + 186, ly + 162], fill=p0[15])
    d.text((lx + 14, ly + 174), "Rem: 142   CF 2GB", fill=p0[9], font=fonts["foot"])
    d.text((lx + lw - 70, ly + 174), "BAT 88%", fill=p0[12], font=fonts["foot"])


def draw_playback_card(img: Image.Image, lx: int, ly: int, lw: int, lh: int, p2: list[str], fonts: dict, as_label: str) -> None:
    d = ImageDraw.Draw(img)
    # Simulated photo gradient background
    for y in range(lh):
        v = 55 + int(95 * (y / lh))
        r = min(255, v + 22)
        g = min(255, v + 10)
        b = max(0, v - 12)
        d.line([(lx, ly + y), (lx + lw, ly + y)], fill=(r, g, b))
    # Subtle horizon hill
    d.polygon([(lx, ly + lh), (lx, ly + int(lh * 0.68)), (lx + lw // 3, ly + int(lh * 0.56)), (lx + lw, ly + int(lh * 0.72)), (lx + lw, ly + lh)], fill=(42, 46, 52))

    overlay = Image.new("RGBA", (lw, lh), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    # Top and bottom translucent bars (Palette 2 index 15, alpha 0x05 ~= 160/255)
    od.rectangle([0, 0, lw, 30], fill=hex_rgba(p2[15], 160))
    od.rectangle([0, lh - 38, lw, lh], fill=hex_rgba(p2[15], 160))
    od.text((10, 7), "100-0087.JPG   X.FINE", fill=hex_rgba(p2[10], 255), font=fonts["foot"])
    od.text((lw - 72, 7), "87 / 142", fill=hex_rgba(p2[9], 255), font=fonts["foot"])
    od.text((10, lh - 29), "1/250s  F5.6  ISO 100  50mm", fill=hex_rgba(p2[10], 255), font=fonts["foot"])
    od.text((lw - 82, lh - 29), as_label, fill=hex_rgba(p2[13], 255), font=fonts["foot"])
    # Highlighted histogram badge
    od.rectangle([lw - 92, 38, lw - 8, 86], fill=hex_rgba(p2[12], 190), outline=hex_rgba(p2[13], 255), width=1)
    for i, h in enumerate((8, 18, 28, 34, 26, 16, 22, 12, 6)):
        bx = lw - 86 + i * 8
        od.rectangle([bx, 80 - h, bx + 5, 80], fill=hex_rgba(p2[9], 240))

    img.alpha_composite(overlay, dest=(lx, ly))
    d.rectangle([lx, ly, lx + lw, ly + lh], outline=p2[5], width=1)


def main() -> int:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    stock_app = STOCK_APP.read_bytes()

    fonts = {
        "h1": load_font(FONT_BOLD_CANDIDATES, 22),
        "h2": load_font(FONT_REG_CANDIDATES, 13),
        "col": load_font(FONT_BOLD_CANDIDATES, 16),
        "row_lbl": load_font(FONT_BOLD_CANDIDATES, 12),
        "tab": load_font(FONT_BOLD_CANDIDATES, 12),
        "row": load_font(FONT_REG_CANDIDATES, 14),
        "row_b": load_font(FONT_BOLD_CANDIDATES, 14),
        "big": load_font(FONT_BOLD_CANDIDATES, 28),
        "foot": load_font(FONT_MONO_CANDIDATES, 11),
    }

    themes = [
        ("Stock 2004 (v1.10)", "stock", "v1.10  AS: STOCK", "AS: STOCK"),
        ("Day: Minolta HC v2 (v1.20)", "hc_v2", "v1.20  LCD -1..+5", "AS: ON/OFF"),
        ("Night: Night Amber (v1.20)", "amber", "v1.20  LCD -5..-2", "AS: ON/OFF"),
    ]

    col_w = 340
    pad_x = 24
    pad_y = 18
    header_h = 84
    menu_h = 228
    info_h = 204
    play_h = 180
    lbl_h = 20

    canvas_w = pad_x * 4 + col_w * 3
    canvas_h = header_h + 30 + (lbl_h + menu_h + pad_y) + (lbl_h + info_h + pad_y) + (lbl_h + play_h + pad_y)

    img = Image.new("RGBA", (canvas_w, canvas_h), (10, 12, 16, 255))
    d = ImageDraw.Draw(img)

    d.text((pad_x, 16), "Konica Minolta a-7 Digital  |  Synthetic CLUT Color-Palette Preview", fill="#FFFFFF", font=fonts["h1"])
    d.text((pad_x, 46), "Not actual 7D OSD layout/fonts (standalone preview, unused by patcher). YCbCr CLUT colors from fw_defs.py.", fill="#8B939E", font=fonts["h2"])

    for col_idx, (title, mode, ver_label, as_label) in enumerate(themes):
        pals = load_theme_palettes(stock_app, mode)
        cx = pad_x + col_idx * (col_w + pad_x)
        cy = header_h

        d.text((cx, cy), title, fill="#F0F2F5", font=fonts["col"])
        cy += 28

        d.text((cx, cy), "Menu (Pal 5 / 6 / 8 / 9, index 11 highlight)", fill="#8B939E", font=fonts["row_lbl"])
        cy += lbl_h
        draw_menu_card(d, cx, cy, col_w, menu_h, pals, fonts, ver_label)
        cy += menu_h + pad_y

        d.text((cx, cy), "Shooting Info (Pal 0, all alpha=0x08)", fill="#8B939E", font=fonts["row_lbl"])
        cy += lbl_h
        draw_info_card(d, cx, cy, col_w, info_h, pals[0], fonts)
        cy += info_h + pad_y

        d.text((cx, cy), "Playback Overlay (Pal 2, index 15 alpha=0x05)", fill="#8B939E", font=fonts["row_lbl"])
        cy += lbl_h
        draw_playback_card(img, cx, cy, col_w, play_h, pals[2], fonts, as_label)

    img.convert("RGB").save(OUT_PATH)
    print(f"WROTE: {OUT_PATH} ({img.size[0]}x{img.size[1]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
