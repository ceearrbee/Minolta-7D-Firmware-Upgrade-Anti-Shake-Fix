import math
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STOCK_DIR = ROOT / "firmware" / "stock" / "extracted" / "7dv110"
STOCK_APP = STOCK_DIR / "km023.app"
STOCK_BRD = STOCK_DIR / "km023.brd"
OUT_ROOT = ROOT / "firmware" / "patched"

BASE_VA = 0x80001000
EXPECTED_APP_SIZE = 1868460
EXPECTED_APP_SHA256 = "7e1ce785d221a4068f1a506b12f019d95782e6bce9fa50ade9e90e596eb3f28c"
EXPECTED_BRD_SHA256 = "d1e8f23ac13782c9be4de9c6f81a0dbed332c35f64a64aa82c4cf2ba33ef13c7"
CLUT_BASE_OFF = 0x0015DCF4
NIGHT_CLUT_BANK_OFF = 0x00035930
NIGHT_PAL7_OFF = 0x0003A180
PALETTE_LOADER_OFF = 0x0003A094
LIVE_REFRESH_HOOK_OFF = 0x00039820
LIVE_REFRESH_TRAMP_OFF = 0x0003A140
BRINDDISP_GET_OFF = 0x000508D8
ANTISHAKE_GET_OFF = 0x0004EFF0
LCD_BRIGHT_LUT_OFF = 0x0015D7E4
RPU_TONE_PTR_TABLE_OFF = 0x001675B4
RPU_TONE_CURVE_COUNT = 17
RPU_SHARP_T1_PTR_OFF = 0x00167410
RPU_SHARP_T2_PTR_OFF = 0x00167604
RPU_SHARP_T3_PTR_OFF = 0x001677A8
RPU_SHARP_ENTRY_COUNT = 35

LEGACY_HC_PALETTES = (1, 4, 5, 6, 8, 9, 10, 12, 13)
FULL_THEME_PALETTES = (0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13)

RELEASE_TARGETS = (
    "7d-mod",
    "7d-mod-no-as",
)

LEGACY_TARGETS = (
    "canary",
    "as-bypass",
    "as-bypass-v2",
    "as-diag",
    "as-force",
    "7d-plus",
    "7d-minolta-hc",
    "7d-minolta-hc-v2",
    "7d-night-amber",
    "7d-night-amber-dim",
)

ALL_TARGETS = (*RELEASE_TARGETS, *LEGACY_TARGETS)

SELF_CONTAINED_LOADER_OFF = 0x0003A094
SELF_CONTAINED_TRAMP_OFF = 0x0003A15C
SELF_CONTAINED_COLOR_TABLE_OFF = 0x0003A194
SELF_CONTAINED_PAL_BLOB_OFF = 0x0003A1D8
SELF_CONTAINED_PAL_DESC_OFF = 0x0003A22C
SELF_CONTAINED_BLOCK_SIZE = 424
SELF_CONTAINED_LIVE_REFRESH_HOOK = bytes.fromhex("0800ec5700000000")


def _clamp_u8(v: float) -> int:
    return max(0, min(255, int(round(v))))


def rgb_to_clut(alpha: int, r: int, g: int, b: int) -> bytes:
    y = _clamp_u8(0.299 * r + 0.587 * g + 0.114 * b)
    cb = _clamp_u8(128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b)
    cr = _clamp_u8(128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b)
    return bytes((alpha, cr, cb, y))


def clut_to_rgb(entry: bytes) -> tuple[int, int, int, int]:
    alpha, cr, cb, y = entry[0], entry[1], entry[2], entry[3]
    r = _clamp_u8(y + 1.402 * (cr - 128))
    g = _clamp_u8(y - 0.344136 * (cb - 128) - 0.714136 * (cr - 128))
    b = _clamp_u8(y + 1.772 * (cb - 128))
    return (alpha, r, g, b)


def _hex_clut(alpha: int, rgb_hex: str) -> bytes:
    h = rgb_hex.lstrip("#")
    return rgb_to_clut(alpha, int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def _pack_entries(entries: list[tuple[int, str]]) -> bytes:
    out = []
    for alpha, rgb_hex in entries:
        if alpha == 0 and rgb_hex.lower() in ("#000000", "000000"):
            out.append(bytes.fromhex("00808000"))
        else:
            out.append(_hex_clut(alpha, rgb_hex))
    return b"".join(out)


def _pack_palette(entries: list[tuple[int, str]]) -> bytes:
    if len(entries) != 16:
        raise ValueError(f"Expected 16 palette entries, got {len(entries)}")
    return _pack_entries(entries)


MINOLTA_HC_BASE = [
    bytes.fromhex("00808000"),
    rgb_to_clut(0x08, 0x00, 0x00, 0x00),
    rgb_to_clut(0x08, 0x0B, 0x0B, 0x0D),
    rgb_to_clut(0x08, 0x14, 0x14, 0x18),
    rgb_to_clut(0x08, 0x20, 0x22, 0x26),
    rgb_to_clut(0x08, 0x30, 0x33, 0x38),
    rgb_to_clut(0x08, 0x6E, 0x74, 0x7E),
    rgb_to_clut(0x08, 0x9E, 0xA4, 0xAE),
    rgb_to_clut(0x08, 0xC2, 0xC7, 0xD0),
    rgb_to_clut(0x08, 0xE4, 0xE6, 0xEB),
    rgb_to_clut(0x08, 0xFF, 0xFF, 0xFF),
    rgb_to_clut(0x08, 0xFF, 0xFF, 0xFF),
    rgb_to_clut(0x08, 0x7A, 0x12, 0x19),
    rgb_to_clut(0x08, 0xD9, 0x23, 0x2E),
    rgb_to_clut(0x08, 0xFF, 0x4D, 0x58),
]


def build_minolta_hc_clut(pal_id: int, stock_app: bytes) -> bytes:
    stock_pal = stock_app[CLUT_BASE_OFF + pal_id * 64 : CLUT_BASE_OFF + (pal_id + 1) * 64]
    if pal_id in (5, 6, 8, 9, 10):
        return b"".join(MINOLTA_HC_BASE + [rgb_to_clut(0x08, 0x00, 0x00, 0x00)])
    if pal_id in (1, 12, 13):
        return b"".join(MINOLTA_HC_BASE + [rgb_to_clut(0x08, 0xD9, 0x23, 0x2E)])
    if pal_id == 4:
        return b"".join(
            MINOLTA_HC_BASE[:12]
            + [
                stock_pal[12 * 4 : 13 * 4],
                stock_pal[13 * 4 : 14 * 4],
                rgb_to_clut(0x08, 0x14, 0x14, 0x18),
                rgb_to_clut(0x08, 0xD9, 0x23, 0x2E),
            ]
        )
    raise ValueError(f"Unexpected palette id: {pal_id}")


MINOLTA_HC_V2_MONO_RAMP = [
    (0x00, "#000000"),
    (0x08, "#000000"),
    (0x08, "#0B0B0D"),
    (0x08, "#141418"),
    (0x08, "#202226"),
    (0x08, "#303338"),
    (0x08, "#6E747E"),
    (0x08, "#9EA4AE"),
    (0x08, "#C2C7D0"),
    (0x08, "#E4E6EB"),
    (0x08, "#FFFFFF"),
]

MINOLTA_HC_V2_FIXED = {
    0: _pack_palette([
        (0x08, "#000000"),
        (0x08, "#040507"),
        (0x08, "#3A3F4B"),
        (0x08, "#4A505E"),
        (0x08, "#5E6575"),
        (0x08, "#747C8E"),
        (0x08, "#8F98A8"),
        (0x08, "#ABB3C0"),
        (0x08, "#C8CED8"),
        (0x08, "#E4E8EE"),
        (0x08, "#FFFFFF"),
        (0x08, "#1D2028"),
        (0x08, "#FFD166"),
        (0x08, "#060709"),
        (0x08, "#0E1014"),
        (0x08, "#D9232E"),
    ]),
    2: _pack_palette([
        (0x00, "#000000"),
        (0x08, "#000000"),
        (0x08, "#0B0B0D"),
        (0x08, "#141418"),
        (0x08, "#202226"),
        (0x08, "#303338"),
        (0x08, "#6E747E"),
        (0x08, "#9EA4AE"),
        (0x08, "#C2C7D0"),
        (0x08, "#FFD166"),
        (0x08, "#FFFFFF"),
        (0x08, "#1C2028"),
        (0x08, "#0D0F14"),
        (0x08, "#D9232E"),
        (0x08, "#FF4D58"),
        (0x05, "#000000"),
    ]),
    3: _pack_palette(
        MINOLTA_HC_V2_MONO_RAMP
        + [
            (0x08, "#FF4D58"),
            (0x08, "#D9232E"),
            (0x08, "#0D0F14"),
            (0x08, "#1A1D24"),
            (0x08, "#FFFFFF"),
        ]
    ),
    7: _pack_palette([
        (0x00, "#000000"),
        (0x08, "#FFFFFF"),
        (0x08, "#14161A"),
        (0x08, "#3C424E"),
        (0x08, "#C8CED8"),
        (0x08, "#242830"),
        (0x08, "#C87600"),
        (0x08, "#FFD166"),
        (0x08, "#8E96A4"),
        (0x08, "#FFE066"),
        (0x08, "#D9232E"),
        (0x08, "#3D9BE9"),
        (0x00, "#000000"),
        (0x00, "#000000"),
        (0x00, "#000000"),
        (0x08, "#000000"),
    ]),
    11: _pack_palette([
        (0x00, "#000000"),
        (0x08, "#FFFFFF"),
        (0x08, "#14161A"),
        (0x08, "#242830"),
        (0x08, "#3C424E"),
        (0x08, "#626A78"),
        (0x08, "#8E96A4"),
        (0x08, "#B8BFC8"),
        (0x08, "#5A1016"),
        (0x08, "#8C1820"),
        (0x08, "#B81E28"),
        (0x08, "#E6323E"),
        (0x05, "#000000"),
        (0x08, "#FFD166"),
        (0x08, "#D9232E"),
        (0x08, "#DCE0E6"),
    ]),
}


def build_minolta_hc_v2_clut(pal_id: int, stock_app: bytes) -> bytes:
    if pal_id in MINOLTA_HC_V2_FIXED:
        return MINOLTA_HC_V2_FIXED[pal_id]
    base = _pack_entries(MINOLTA_HC_V2_MONO_RAMP + [(0x08, "#FFD166")])
    if pal_id == 4:
        stock_pal = stock_app[CLUT_BASE_OFF + pal_id * 64 : CLUT_BASE_OFF + (pal_id + 1) * 64]
        return (
            base
            + stock_pal[12 * 4 : 13 * 4]
            + stock_pal[13 * 4 : 14 * 4]
            + _hex_clut(0x08, "#141418")
            + _hex_clut(0x08, "#D9232E")
        )
    if pal_id == 5:
        return base + _pack_palette_tail(["#7A1219", "#D9232E", "#FF4D58", "#000000"])
    if pal_id == 6:
        return base + _pack_palette_tail(["#0F5C3A", "#1E9E63", "#4CD495", "#000000"])
    if pal_id in (1, 12):
        return base + _pack_palette_tail(["#0F5C3A", "#1E9E63", "#4CD495", "#D9232E"])
    if pal_id == 8:
        return base + _pack_palette_tail(["#003B73", "#0068B7", "#3D9BE9", "#000000"])
    if pal_id in (9, 10):
        return base + _pack_palette_tail(["#7A4600", "#C87600", "#F5A623", "#000000"])
    if pal_id == 13:
        return base + _pack_palette_tail(["#7A4600", "#C87600", "#F5A623", "#D9232E"])
    raise ValueError(f"Unexpected palette id: {pal_id}")


def _pack_palette_tail(hex_colors: list[str]) -> bytes:
    return b"".join(_hex_clut(0x08, c) for c in hex_colors)


NIGHT_AMBER_RAMP = [
    (0x00, "#000000"),
    (0x08, "#000000"),
    (0x08, "#0A0702"),
    (0x08, "#181006"),
    (0x08, "#2E1E0C"),
    (0x08, "#4F3616"),
    (0x08, "#755122"),
    (0x08, "#9E6E2E"),
    (0x08, "#C48A3C"),
    (0x08, "#E6AC56"),
    (0x08, "#F5BE66"),
]

NIGHT_AMBER_FIXED = {
    0: _pack_palette([
        (0x08, "#000000"),
        (0x08, "#000000"),
        (0x08, "#36260E"),
        (0x08, "#4A3314"),
        (0x08, "#63441A"),
        (0x08, "#755122"),
        (0x08, "#8A6024"),
        (0x08, "#B58034"),
        (0x08, "#D49844"),
        (0x08, "#E6AC56"),
        (0x08, "#F5BE66"),
        (0x08, "#1A1104"),
        (0x08, "#FFD07A"),
        (0x08, "#000000"),
        (0x08, "#060400"),
        (0x08, "#F07A48"),
    ]),
    2: _pack_palette([
        (0x00, "#000000"),
        (0x08, "#000000"),
        (0x08, "#0A0702"),
        (0x08, "#181006"),
        (0x08, "#2E1E0C"),
        (0x08, "#4F3616"),
        (0x08, "#755122"),
        (0x08, "#9E6E2E"),
        (0x08, "#C48A3C"),
        (0x08, "#FFD07A"),
        (0x08, "#F5BE66"),
        (0x08, "#2E1E0C"),
        (0x08, "#181006"),
        (0x08, "#BF4E28"),
        (0x08, "#F07A48"),
        (0x05, "#000000"),
    ]),
    3: _pack_palette(
        NIGHT_AMBER_RAMP
        + [
            (0x08, "#F07A48"),
            (0x08, "#BF4E28"),
            (0x08, "#0A0702"),
            (0x08, "#1A1104"),
            (0x08, "#FFD07A"),
        ]
    ),
    7: _pack_palette([
        (0x00, "#000000"),
        (0x08, "#F5BE66"),
        (0x08, "#181006"),
        (0x08, "#4F3616"),
        (0x08, "#C48A3C"),
        (0x08, "#2E1E0C"),
        (0x08, "#943E1E"),
        (0x08, "#FFD07A"),
        (0x08, "#9E6E2E"),
        (0x08, "#FFDF94"),
        (0x08, "#F07A48"),
        (0x08, "#755122"),
        (0x00, "#000000"),
        (0x00, "#000000"),
        (0x00, "#000000"),
        (0x08, "#000000"),
    ]),
    11: _pack_palette([
        (0x00, "#000000"),
        (0x08, "#F5BE66"),
        (0x08, "#1A1104"),
        (0x08, "#2E1E0C"),
        (0x08, "#4F3616"),
        (0x08, "#755122"),
        (0x08, "#9E6E2E"),
        (0x08, "#C48A3C"),
        (0x08, "#3B1B0E"),
        (0x08, "#632914"),
        (0x08, "#943E1E"),
        (0x08, "#BF4E28"),
        (0x05, "#000000"),
        (0x08, "#FFD07A"),
        (0x08, "#D96638"),
        (0x08, "#E6AC56"),
    ]),
}


def build_night_amber_clut(pal_id: int, stock_app: bytes) -> bytes:
    if pal_id in NIGHT_AMBER_FIXED:
        return NIGHT_AMBER_FIXED[pal_id]
    base = _pack_entries(NIGHT_AMBER_RAMP + [(0x08, "#FFDF94")])
    if pal_id == 4:
        return base + _pack_palette_tail(["#C48A3C", "#9E6E2E", "#181006", "#F07A48"])
    if pal_id in (5, 6, 8, 9, 10):
        return base + _pack_palette_tail(["#632914", "#943E1E", "#D96638", "#000000"])
    if pal_id in (1, 12, 13):
        return base + _pack_palette_tail(["#632914", "#943E1E", "#D96638", "#F07A48"])
    raise ValueError(f"Unexpected palette id: {pal_id}")


def build_minolta_hc_v2_day_clut(pal_id: int, stock_app: bytes) -> bytes:
    pal = build_minolta_hc_v2_clut(pal_id, stock_app)
    if pal_id == 8:
        return _hex_clut(0x08, "#000000") + pal[4:]
    return pal


def build_night_amber_v2_clut(pal_id: int, stock_app: bytes) -> bytes:
    if pal_id in NIGHT_AMBER_FIXED:
        return NIGHT_AMBER_FIXED[pal_id]
    ramp = list(NIGHT_AMBER_RAMP)
    if pal_id == 8:
        ramp[0] = (0x08, "#000000")
    base = _pack_entries(ramp + [(0x08, "#FFDF94")])
    if pal_id == 4:
        return base + _pack_palette_tail(["#C48A3C", "#9E6E2E", "#181006", "#F07A48"])
    if pal_id in (5, 6, 8, 9, 10):
        return base + _pack_palette_tail(["#7A3218", "#BF4E28", "#F07A48", "#000000"])
    if pal_id in (1, 12, 13):
        return base + _pack_palette_tail(["#7A3218", "#BF4E28", "#F07A48", "#F07A48"])
    raise ValueError(f"Unexpected palette id: {pal_id}")


AS_BYPASS_V2_CORE = [
    (0x00013B6C, bytes.fromhex("1040015a"), bytes.fromhex("00000000"), "VA 0x80014b6c: beqz $v0, 0x800150d8 -> nop"),
    (
        0x00035924,
        bytes.fromhex("03e010250c034870"),
        bytes.fromhex("03e0000800000000"),
        "VA 0x80036924: BrHandler() -> jr $ra; nop",
    ),
    (
        0x000366DC,
        bytes.fromhex("27bdfff8afbf0004"),
        bytes.fromhex("03e0000800000000"),
        "VA 0x800376dc: BrShutDown() -> jr $ra; nop",
    ),
    (
        0x000367B4,
        bytes.fromhex("03e010250c034842"),
        bytes.fromhex("03e0000800000000"),
        "VA 0x800377b4: BrCaptCtrl() -> jr $ra; nop",
    ),
    (
        0x00036964,
        bytes.fromhex("27bdfff8afbf0004"),
        bytes.fromhex("03e0000800000000"),
        "VA 0x80037964: Br cmd 0x1c00 -> jr $ra; nop",
    ),
]

CODE_TARGETS = {
    "canary": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000111"), "Header version 1.10 -> 1.11"),
    ],
    "as-bypass": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000112"), "Header version 1.10 -> 1.12"),
        (0x00013B6C, bytes.fromhex("1040015a"), bytes.fromhex("00000000"), "VA 0x80014b6c: beqz $v0, 0x800150d8 -> nop"),
        (
            0x000367B4,
            bytes.fromhex("03e010250c034842"),
            bytes.fromhex("03e0000800000000"),
            "VA 0x800377b4: BrCaptCtrl() -> jr $ra; nop",
        ),
    ],
    "as-bypass-v2": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000113"), "Header version 1.10 -> 1.13"),
        *AS_BYPASS_V2_CORE,
    ],
    "as-diag": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000114"), "Header version 1.10 -> 1.14"),
        (0x00013B6C, bytes.fromhex("1040015a"), bytes.fromhex("00000000"), "VA 0x80014b6c: beqz $v0, 0x800150d8 -> nop"),
        (
            0x0003590C,
            bytes.fromhex("0c004e5f"),
            bytes.fromhex("00000000"),
            "VA 0x8003690c: set_BrTimeoutErr sysFatal -> nop",
        ),
        (
            0x000366DC,
            bytes.fromhex("27bdfff8afbf0004"),
            bytes.fromhex("03e0000800000000"),
            "VA 0x800376dc: BrShutDown() -> jr $ra; nop",
        ),
        (
            0x00036964,
            bytes.fromhex("27bdfff8afbf0004"),
            bytes.fromhex("03e0000800000000"),
            "VA 0x80037964: Br cmd 0x1c00 -> jr $ra; nop",
        ),
        (
            0x000367B4,
            bytes.fromhex(
                "03e010250c03484227acffe8309300ff30b200ff3c1080162610e7403c11a801"
                "3631c01c9605ff7034190f0030a37f0014790004000000003c0480110800de55"
                "2484af5c0c000e0a0000000010400004000000003c0480110800de552484af70"
                "0c0288a500000000104000043c0480112484af840800de5502602825"
            ),
            bytes.fromhex(
                "27bdffe8afbf0014"
                "3c08802991096a2e910a6a2f00094e00000a5400012a3025"
                "3c0b80169569e6b40000000000c93025"
                "95096a368d6ae6988d68e69c00093c00314a00ff000a5200310800ff00ea382500e83825"
                "3c0480122484ceb83c05800334a578400c0332e700000000"
                "8fbf00140000000003e0000827bd0018"
            ),
            "VA 0x800377b4: BrCaptCtrl() -> sprintf Br diag hex into EXIF Software",
        ),
        (
            0x00036840,
            bytes.fromhex("00131840273978600323182184630000"),
            b"A7D %08x %08x\x00\x00\x00",
            "VA 0x80037840: format string 'A7D %08x %08x'",
        ),
    ],
    "as-force": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000115"), "Header version 1.10 -> 1.15"),
        (0x00013B6C, bytes.fromhex("1040015a"), bytes.fromhex("00000000"), "VA 0x80014b6c: beqz $v0, 0x800150d8 -> nop"),
        (
            0x0003590C,
            bytes.fromhex("0c004e5f"),
            bytes.fromhex("00000000"),
            "VA 0x8003690c: set_BrTimeoutErr sysFatal -> nop",
        ),
        (
            0x000364A8,
            bytes.fromhex("27bdfff8afbf0004"),
            bytes.fromhex("03e0000834020001"),
            "VA 0x800374a8: IsBrResOK() -> jr $ra; ori $v0, $zero, 1",
        ),
        (
            0x000366DC,
            bytes.fromhex("27bdfff8afbf0004"),
            bytes.fromhex("03e0000800000000"),
            "VA 0x800376dc: BrShutDown() -> jr $ra; nop",
        ),
    ],
    "7d-plus": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000116"), "Header version 1.10 -> 1.16"),
        *AS_BYPASS_V2_CORE,
    ],
    "7d-minolta-hc": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000117"), "Header version 1.10 -> 1.17"),
        *AS_BYPASS_V2_CORE,
    ],
    "7d-minolta-hc-v2": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000118"), "Header version 1.10 -> 1.18"),
        *AS_BYPASS_V2_CORE,
    ],
    "7d-night-amber": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000119"), "Header version 1.10 -> 1.19"),
        *AS_BYPASS_V2_CORE,
    ],
    "7d-night-amber-dim": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000120"), "Header version 1.10 -> 1.20"),
        *AS_BYPASS_V2_CORE,
    ],
    "7d-mod": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000120"), "Header version 1.10 -> 1.20"),
    ],
    "7d-mod-no-as": [
        (0x00000004, bytes.fromhex("00000110"), bytes.fromhex("00000120"), "Header version 1.10 -> 1.20"),
        *AS_BYPASS_V2_CORE,
    ],
}


def _dqt_patches_legacy(stock_app: bytes) -> list[tuple[int, bytes, bytes, str]]:
    return [
        (
            0x0010A3BC,
            stock_app[0x0010A3BC : 0x0010A43C],
            stock_app[0x0010A33C : 0x0010A3BC],
            "JPEG DQT Fine (Luma+Chroma) <- Extra Fine (max 21 -> max 6)",
        ),
        (
            0x0010A43C,
            stock_app[0x0010A43C : 0x0010A4BC],
            stock_app[0x0010A3BC : 0x0010A43C],
            "JPEG DQT Standard (Luma+Chroma) <- Fine (max 60 -> max 21)",
        ),
        (
            0x0010A53C,
            stock_app[0x0010A53C : 0x0010A5BC],
            stock_app[0x0010A43C : 0x0010A4BC],
            "JPEG DQT Screen-nail (Luma+Chroma) <- Standard (max 255 -> max 60)",
        ),
    ]


def _dqt_patches_v2(stock_app: bytes) -> list[tuple[int, bytes, bytes, str]]:
    return [
        (
            0x0010A33C,
            stock_app[0x0010A33C : 0x0010A3BC],
            stock_app[0x0010A2BC : 0x0010A33C],
            "JPEG DQT Fine 0x0020 (Luma+Chroma) <- Extra Fine 0x0010 (max 6/5 -> max 2)",
        ),
        (
            0x0010A3BC,
            stock_app[0x0010A3BC : 0x0010A43C],
            stock_app[0x0010A33C : 0x0010A3BC],
            "JPEG DQT Standard 0x0030 (Luma+Chroma) <- Fine 0x0020 (max 21/17 -> max 6/5)",
        ),
        (
            0x0010A43C,
            stock_app[0x0010A43C : 0x0010A4BC],
            stock_app[0x0010A3BC : 0x0010A43C],
            "JPEG DQT Tier4 0x0040 (Luma+Chroma) <- Standard 0x0030 (max 60/49 -> max 21/17)",
        ),
        (
            0x0010A53C,
            stock_app[0x0010A53C : 0x0010A5BC],
            stock_app[0x0010A43C : 0x0010A4BC],
            "JPEG DQT Screen-nail 0x2000 (Luma+Chroma) <- Tier4 0x0040 (max 255 -> max 60/49)",
        ),
    ]


def smooth_rpu_tone_curve(stock_curve: bytes) -> bytes:
    if len(stock_curve) != 256:
        raise ValueError(f"Expected 256-byte RPU tone curve, got {len(stock_curve)}")
    arr = [float(v) for v in stock_curve[:255]]
    for _ in range(3):
        nxt = arr[:]
        nxt[0] = arr[0]
        nxt[1] = (arr[0] + 2.0 * arr[1] + arr[2]) / 4.0
        for i in range(2, 253):
            nxt[i] = (
                arr[i - 2] + 4.0 * arr[i - 1] + 6.0 * arr[i] + 4.0 * arr[i + 1] + arr[i + 2]
            ) / 16.0
        nxt[253] = (arr[252] + 2.0 * arr[253] + arr[254]) / 4.0
        nxt[254] = (arr[253] + 3.0 * arr[254]) / 4.0
        arr = nxt
    tail = float(stock_curve[255])
    raw = arr + [tail]
    scale = 4096.0 / sum(raw)
    scaled = [x * scale for x in raw]
    ints = [max(1, min(255, int(math.floor(x)))) for x in scaled]
    rem = 4096 - sum(ints)
    if rem > 0:
        order = sorted(range(256), key=lambda i: scaled[i] - ints[i], reverse=True)
        for i in order:
            if rem == 0:
                break
            if ints[i] < 255:
                ints[i] += 1
                rem -= 1
    elif rem < 0:
        order = sorted(range(256), key=lambda i: scaled[i] - ints[i])
        for i in order:
            if rem == 0:
                break
            if ints[i] > 1:
                ints[i] -= 1
                rem += 1
    return bytes(ints)


def _smooth_shadow_atten_lut(start_val: int, ramp_len: int) -> bytes:
    out = []
    for i in range(256):
        if i < ramp_len:
            t = 0.5 * (1.0 - math.cos(math.pi * i / ramp_len))
            v = int(round(start_val + (128 - start_val) * t))
            out.append(max(24, min(128, v)))
        else:
            out.append(128)
    for i in range(1, 256):
        if out[i] < out[i - 1]:
            out[i] = out[i - 1]
    out[255] = 128
    return bytes(out)


def _scale_edge_gain_lut(stock_lut: bytes, new_max: int) -> bytes:
    old_max = max(stock_lut)
    scale = new_max / old_max
    out = [max(1, min(new_max, int(round(v * scale)))) for v in stock_lut]
    if max(out) != new_max:
        out = [new_max if v == old_max else x for v, x in zip(stock_lut, out)]
    return bytes(out)


def _rpu_sharp_nr_patches(stock_app: bytes) -> list[tuple[int, bytes, bytes, str]]:
    patches: list[tuple[int, bytes, bytes, str]] = []
    t2_target_1600 = (7, 9, 13, 19, 27)
    t2_target_3200 = (5, 7, 10, 13, 19)
    t3_params = {
        3: (56, 20),
        4: (40, 26),
        5: (28, 30),
        6: (24, 34),
    }
    for sh in range(5):
        for iso in range(7):
            idx = sh * 7 + iso
            va1 = struct.unpack_from(">I", stock_app, RPU_SHARP_T1_PTR_OFF + idx * 4)[0]
            va2 = struct.unpack_from(">I", stock_app, RPU_SHARP_T2_PTR_OFF + idx * 4)[0]
            va3 = struct.unpack_from(">I", stock_app, RPU_SHARP_T3_PTR_OFF + idx * 4)[0]
            foff1 = va1 - BASE_VA
            foff2 = va2 - BASE_VA
            foff3 = va3 - BASE_VA

            if iso == 5:
                orig1 = stock_app[foff1 : foff1 + 180]
                buf1 = bytearray(orig1)
                buf1[19] = 0
                buf1[78] = 0x00
                buf1[79] = 0x80
                buf1[111] = t2_target_1600[sh]
                buf1[179] = 16
                patches.append(
                    (foff1, orig1, bytes(buf1), f"RPU Sharp T1 [sh={sh}, ISO 1600] reduced NR smear")
                )
                orig2 = stock_app[foff2 : foff2 + 256]
                rep2 = _scale_edge_gain_lut(orig2, t2_target_1600[sh])
                patches.append(
                    (foff2, orig2, rep2, f"RPU Sharp T2 [sh={sh}, ISO 1600] max={t2_target_1600[sh]}")
                )
            elif iso == 6:
                orig1 = stock_app[foff1 : foff1 + 180]
                buf1 = bytearray(orig1)
                buf1[19] = 1
                buf1[111] = t2_target_3200[sh]
                patches.append(
                    (foff1, orig1, bytes(buf1), f"RPU Sharp T1 [sh={sh}, ISO 3200] reduced NR smear")
                )
                orig2 = stock_app[foff2 : foff2 + 256]
                rep2 = _scale_edge_gain_lut(orig2, t2_target_3200[sh])
                patches.append(
                    (foff2, orig2, rep2, f"RPU Sharp T2 [sh={sh}, ISO 3200] max={t2_target_3200[sh]}")
                )

            if iso in t3_params:
                start_val, ramp_len = t3_params[iso]
                orig3 = stock_app[foff3 : foff3 + 256]
                rep3 = _smooth_shadow_atten_lut(start_val, ramp_len)
                patches.append(
                    (foff3, orig3, rep3, f"RPU Shadow NR T3 [sh={sh}, iso={iso}] cos({start_val}..128/{ramp_len})")
                )
    return patches


def _rpu_tone_curve_patches(stock_app: bytes) -> list[tuple[int, bytes, bytes, str]]:
    patches = []
    for idx in range(RPU_TONE_CURVE_COUNT):
        va = struct.unpack_from(">I", stock_app, RPU_TONE_PTR_TABLE_OFF + idx * 4)[0]
        foff = va - BASE_VA
        orig = stock_app[foff : foff + 256]
        smoothed = smooth_rpu_tone_curve(orig)
        patches.append((foff, orig, smoothed, f"RPU Tone Curve [{idx}] smoothed (sum=4096)"))
    return patches


DUAL_THEME_PALETTE_LOADER = bytes.fromhex(
    "27bdfff8afbf00043c0380168078e7b12463ecf4070000093419000714990004"
    "0324c02b3c038003100000063463b180009820233c038003346369300004c180"
    "007818213c19a8013739e010340500108c78000024630004af38000024a5ffff"
    "14a0fffb273900040c02ee22000000008fbf00040000000003e0000827bd0008"
)
LIVE_REFRESH_HOOK_EXP = bytes.fromhex("0803485327bd0004")
LIVE_REFRESH_HOOK = bytes.fromhex("0800ec5000000000")
LIVE_REFRESH_TRAMP = bytes.fromhex(
    "3c0380388c636a3c00000000106000083c0480298c8445c0000000002c83000e"
    "10600003000000000c00ec2500000000340200000803485327bd0004"
)


def _dual_theme_code_patches(stock_app: bytes) -> list[tuple[int, bytes, bytes, str]]:
    return [
        (
            PALETTE_LOADER_OFF,
            stock_app[PALETTE_LOADER_OFF : PALETTE_LOADER_OFF + len(DUAL_THEME_PALETTE_LOADER)],
            DUAL_THEME_PALETTE_LOADER,
            "VA 0x8003b094: dual-theme CLUT loader (Day=[0x8015e7b1]<0, Night>=0)",
        ),
        (
            LIVE_REFRESH_HOOK_OFF,
            LIVE_REFRESH_HOOK_EXP,
            LIVE_REFRESH_HOOK,
            "VA 0x8003a820: LCD brightness setter -> live CLUT refresh trampoline",
        ),
        (
            LIVE_REFRESH_TRAMP_OFF,
            stock_app[LIVE_REFRESH_TRAMP_OFF : LIVE_REFRESH_TRAMP_OFF + len(LIVE_REFRESH_TRAMP)],
            LIVE_REFRESH_TRAMP,
            "VA 0x8003b140: live CLUT refresh trampoline -> jal 0x8003b094",
        ),
    ]


NIGHT_AMBER_COMPACT_COLORS = [
    *NIGHT_AMBER_RAMP,
    (0x08, "#FFD07A"),
    (0x08, "#FFDF94"),
    (0x08, "#7A3218"),
    (0x08, "#BF4E28"),
    (0x08, "#F07A48"),
    (0x05, "#000000"),
]

NIGHT_AMBER_COMPACT_FULL = (
    0, [1, 1, 4, 5, 6, 6, 7, 8, 8, 9, 10, 3, 11, 1, 2, 15],
    2, [0, 1, 2, 3, 4, 5, 6, 7, 8, 11, 10, 4, 3, 14, 15, 16],
    7, [0, 10, 3, 5, 8, 4, 13, 11, 7, 12, 15, 6, 0, 0, 0, 1],
    11, [0, 10, 3, 4, 5, 6, 7, 8, 4, 13, 14, 15, 16, 11, 14, 9],
)

NIGHT_AMBER_COMPACT_TAILS = (
    [15, 14, 2, 3, 11],
    [12, 8, 7, 3, 15],
    [12, 13, 14, 15, 1],
    [12, 13, 14, 15, 15],
)

NIGHT_AMBER_COMPACT_DESC = bytes([
    0, 0xCF, 16, 0xC0, 0xC5, 0xCA, 0xCA, 32, 0xCA, 0xCA, 0xCA, 48, 0xCF, 0xCF,
])

SELF_CONTAINED_PALETTE_LOADER = bytes.fromhex(
    "27bdfff8afbf00043c0380168078e7b13c19a8013739e0100701000c34050010"
    "2463ecf40004c180007818218c78000024630004af38000024a5ffff14a0fffb"
    "273900041000001a000000003c028004004418218066b22c3405000030d8007f"
    "0058182104c100082cb8000b1300000600a0c02514a000063407000800873823"
    "100000032cf800019078b1d8246300010018c0800058c0218f18b19424a50001"
    "af3800002ca7001014e0ffee273900040c02ee22000000008fbf000400000000"
    "03e0000827bd0008"
)

SELF_CONTAINED_LIVE_REFRESH_TRAMP = bytes.fromhex(
    "3c0380388c636a3c3c048029106000078c8445c0000000002c83000e10600003"
    "000000000c00ec2500000000340200000803485327bd0004"
)


def _build_self_contained_night_data() -> bytes:
    color_table = _pack_entries(NIGHT_AMBER_COMPACT_COLORS)
    if len(color_table) != 68:
        raise ValueError(f"Expected 68-byte color table, got {len(color_table)}")
    full_blob = bytearray()
    for i in range(0, len(NIGHT_AMBER_COMPACT_FULL), 2):
        full_blob.extend(NIGHT_AMBER_COMPACT_FULL[i + 1])
    tail_blob = bytearray()
    for tail in NIGHT_AMBER_COMPACT_TAILS:
        tail_blob.extend(tail)
    blob = bytes(full_blob) + bytes(tail_blob)
    if len(blob) != 84:
        raise ValueError(f"Expected 84-byte palette blob, got {len(blob)}")
    return color_table + blob + NIGHT_AMBER_COMPACT_DESC + b"\x00\x00"


def _decode_compact_night_cluts(data: bytes, color_off: int, blob_off: int, desc_off: int) -> dict[int, bytes]:
    colors = [data[color_off + i * 4 : color_off + (i + 1) * 4] for i in range(17)]
    out: dict[int, bytes] = {}
    for pal_id in range(14):
        desc = data[desc_off + pal_id]
        is_ramp = (desc & 0x80) != 0
        off = desc & 0x7F
        pal = bytearray()
        for idx in range(16):
            if is_ramp and idx < 11:
                c_idx = 1 if (pal_id == 8 and idx == 0) else idx
            else:
                c_idx = data[blob_off + off]
                off += 1
            pal.extend(colors[c_idx])
        out[pal_id] = bytes(pal)
    return out


def decode_self_contained_night_cluts(data: bytes) -> dict[int, bytes]:
    return _decode_compact_night_cluts(
        data,
        SELF_CONTAINED_COLOR_TABLE_OFF,
        SELF_CONTAINED_PAL_BLOB_OFF,
        SELF_CONTAINED_PAL_DESC_OFF,
    )


def get_self_contained_night_cluts() -> dict[int, bytes]:
    return _decode_compact_night_cluts(_build_self_contained_night_data(), 0, 68, 152)


def build_self_contained_dual_theme_patches(stock_app: bytes) -> list[tuple[int, bytes, bytes, str]]:
    block = (
        SELF_CONTAINED_PALETTE_LOADER
        + SELF_CONTAINED_LIVE_REFRESH_TRAMP
        + _build_self_contained_night_data()
    )
    if len(block) != SELF_CONTAINED_BLOCK_SIZE:
        raise ValueError(f"Expected {SELF_CONTAINED_BLOCK_SIZE}-byte dual-theme block, got {len(block)}")
    return [
        (
            SELF_CONTAINED_LOADER_OFF,
            stock_app[SELF_CONTAINED_LOADER_OFF : SELF_CONTAINED_LOADER_OFF + len(block)],
            block,
            "VA 0x8003b094..0x8003b23c: self-contained dual-theme loader, trampoline & Night Amber CLUT",
        ),
        (
            LIVE_REFRESH_HOOK_OFF,
            LIVE_REFRESH_HOOK_EXP,
            SELF_CONTAINED_LIVE_REFRESH_HOOK,
            "VA 0x8003a820: LCD brightness setter -> live CLUT refresh trampoline (0x8003b15c)",
        ),
    ]


def _v120_common_patches(stock_app: bytes) -> list[tuple[int, bytes, bytes, str]]:
    patches: list[tuple[int, bytes, bytes, str]] = []
    patches.extend(_dqt_patches_v2(stock_app))
    patches.extend(_exif_version_patches("1.20"))
    patches.append(
        (
            LCD_BRIGHT_LUT_OFF + 3,
            bytes.fromhex("140e0802"),
            bytes.fromhex("1e160e06"),
            "LCD DispIC reg 0x8e LUT [-5..-2]: -20/-14/-8/-2 -> -30/-22/-14/-6",
        )
    )
    patches.extend(_rpu_tone_curve_patches(stock_app))
    patches.extend(_rpu_sharp_nr_patches(stock_app))
    for pal_id in FULL_THEME_PALETTES:
        off = CLUT_BASE_OFF + pal_id * 64
        patches.append(
            (
                off,
                stock_app[off : off + 64],
                build_minolta_hc_v2_day_clut(pal_id, stock_app),
                f"OSD CLUT Day Bank Palette {pal_id} -> Minolta HC v2 (-1..+5)",
            )
        )
    pal7_day_off = CLUT_BASE_OFF + 7 * 64
    patches.append(
        (
            pal7_day_off,
            stock_app[pal7_day_off : pal7_day_off + 64],
            MINOLTA_HC_V2_FIXED[7],
            "OSD CLUT Day Bank Palette 7 -> Minolta HC v2 (-1..+5)",
        )
    )
    patches.extend(build_self_contained_dual_theme_patches(stock_app))
    return patches


def _exif_version_patches(ver_str: str) -> list[tuple[int, bytes, bytes, str]]:
    ver = ver_str.encode("ascii")
    if len(ver) != 4:
        raise ValueError(f"Expected 4-char version string like '1.18', got {ver_str!r}")
    return [
        (0x0011BEB8, b"ALPHA-7 DIGITAL v1.10", b"ALPHA-7 DIGITAL v" + ver, f"EXIF Software ALPHA-7 v{ver_str}"),
        (0x0011BEDC, b"MAXXUM 7D v1.10      ", b"MAXXUM 7D v" + ver + b"      ", f"EXIF Software MAXXUM 7D v{ver_str}"),
        (0x0011BEF4, b"DYNAX 7D v1.10       ", b"DYNAX 7D v" + ver + b"       ", f"EXIF Software DYNAX 7D v{ver_str}"),
    ]


def get_patches(name: str, stock_app: bytes) -> list[tuple[int, bytes, bytes, str]]:
    if name not in CODE_TARGETS:
        raise ValueError(f"Unknown target: {name}")
    patches = list(CODE_TARGETS[name])
    if name in ("7d-plus", "7d-minolta-hc"):
        patches.extend(_dqt_patches_legacy(stock_app))
    if name == "7d-minolta-hc":
        for pal_id in LEGACY_HC_PALETTES:
            off = CLUT_BASE_OFF + pal_id * 64
            patches.append(
                (
                    off,
                    stock_app[off : off + 64],
                    build_minolta_hc_clut(pal_id, stock_app),
                    f"OSD CLUT Palette {pal_id} -> Minolta Monochrome High-Contrast",
                )
            )
    if name == "7d-minolta-hc-v2":
        patches.extend(_dqt_patches_v2(stock_app))
        patches.extend(_exif_version_patches("1.18"))
        for pal_id in FULL_THEME_PALETTES:
            off = CLUT_BASE_OFF + pal_id * 64
            patches.append(
                (
                    off,
                    stock_app[off : off + 64],
                    build_minolta_hc_v2_clut(pal_id, stock_app),
                    f"OSD CLUT Palette {pal_id} -> Minolta HC v2 (full coverage)",
                )
            )
    if name == "7d-night-amber":
        patches.extend(_dqt_patches_v2(stock_app))
        patches.extend(_exif_version_patches("1.19"))
        for pal_id in FULL_THEME_PALETTES:
            off = CLUT_BASE_OFF + pal_id * 64
            patches.append(
                (
                    off,
                    stock_app[off : off + 64],
                    build_night_amber_clut(pal_id, stock_app),
                    f"OSD CLUT Palette {pal_id} -> Night Amber (full coverage)",
                )
            )
    if name == "7d-night-amber-dim":
        patches.extend(_dqt_patches_v2(stock_app))
        patches.extend(_exif_version_patches("1.20"))
        patches.append(
            (
                LCD_BRIGHT_LUT_OFF + 3,
                bytes.fromhex("140e0802"),
                bytes.fromhex("1e160e06"),
                "LCD DispIC reg 0x8e LUT [-5..-2]: -20/-14/-8/-2 -> -30/-22/-14/-6",
            )
        )
        patches.extend(_rpu_tone_curve_patches(stock_app))
        patches.extend(_rpu_sharp_nr_patches(stock_app))
        for pal_id in FULL_THEME_PALETTES:
            off = CLUT_BASE_OFF + pal_id * 64
            patches.append(
                (
                    off,
                    stock_app[off : off + 64],
                    build_minolta_hc_v2_day_clut(pal_id, stock_app),
                    f"OSD CLUT Day Bank Palette {pal_id} -> Minolta HC v2 (-1..+5)",
                )
            )
        for slot_idx, pal_id in enumerate(FULL_THEME_PALETTES):
            off = NIGHT_CLUT_BANK_OFF + slot_idx * 64
            patches.append(
                (
                    off,
                    stock_app[off : off + 64],
                    build_night_amber_v2_clut(pal_id, stock_app),
                    f"OSD CLUT Night Bank slot {slot_idx} (Pal {pal_id}) -> Night Amber (-5..-2)",
                )
            )
        pal7_day_off = CLUT_BASE_OFF + 7 * 64
        patches.append(
            (
                pal7_day_off,
                stock_app[pal7_day_off : pal7_day_off + 64],
                MINOLTA_HC_V2_FIXED[7],
                "OSD CLUT Day Bank Palette 7 -> Minolta HC v2 (-1..+5)",
            )
        )
        patches.append(
            (
                NIGHT_PAL7_OFF,
                stock_app[NIGHT_PAL7_OFF : NIGHT_PAL7_OFF + 64],
                NIGHT_AMBER_FIXED[7],
                "OSD CLUT Night Bank Palette 7 -> Night Amber (-5..-2)",
            )
        )
        patches.append(
            (
                BRINDDISP_GET_OFF,
                stock_app[BRINDDISP_GET_OFF : BRINDDISP_GET_OFF + 8],
                bytes.fromhex("03e0000834020000"),
                "VA 0x800518d8: BRINDDISP_get() -> jr $ra; ori $v0, $zero, 0",
            )
        )
        patches.append(
            (
                ANTISHAKE_GET_OFF,
                stock_app[ANTISHAKE_GET_OFF : ANTISHAKE_GET_OFF + 8],
                bytes.fromhex("03e0000834020000"),
                "VA 0x8004fff0: ANTISHAKE_get() -> jr $ra; ori $v0, $zero, 0",
            )
        )
        patches.extend(_dual_theme_code_patches(stock_app))
    if name in ("7d-mod", "7d-mod-no-as"):
        patches.extend(_v120_common_patches(stock_app))
    if name == "7d-mod-no-as":
        patches.append(
            (
                BRINDDISP_GET_OFF,
                stock_app[BRINDDISP_GET_OFF : BRINDDISP_GET_OFF + 8],
                bytes.fromhex("03e0000834020000"),
                "VA 0x800518d8: BRINDDISP_get() -> jr $ra; ori $v0, $zero, 0",
            )
        )
        patches.append(
            (
                ANTISHAKE_GET_OFF,
                stock_app[ANTISHAKE_GET_OFF : ANTISHAKE_GET_OFF + 8],
                bytes.fromhex("03e0000834020000"),
                "VA 0x8004fff0: ANTISHAKE_get() -> jr $ra; ori $v0, $zero, 0",
            )
        )
    return patches


AS_BYPASS_V2_DISASM = [
    (0x00013B6C, 1, [("nop", "")]),
    (0x00035924, 2, [("jr", "$ra"), ("nop", "")]),
    (0x000366DC, 2, [("jr", "$ra"), ("nop", "")]),
    (0x000367B4, 2, [("jr", "$ra"), ("nop", "")]),
    (0x00036964, 2, [("jr", "$ra"), ("nop", "")]),
]

DISASM_CHECKS = {
    "as-bypass": [
        (0x00013B6C, 1, [("nop", "")]),
        (0x000367B4, 2, [("jr", "$ra"), ("nop", "")]),
    ],
    "as-bypass-v2": AS_BYPASS_V2_DISASM,
    "as-diag": [
        (0x00013B6C, 1, [("nop", "")]),
        (0x0003590C, 1, [("nop", "")]),
        (0x000366DC, 2, [("jr", "$ra"), ("nop", "")]),
        (0x00036964, 2, [("jr", "$ra"), ("nop", "")]),
        (
            0x000367B4,
            31,
            [
                ("addiu", "$sp, $sp, -0x18"),
                ("sw", "$ra, 0x14($sp)"),
                ("lui", "$t0, 0x8029"),
                ("lbu", "$t1, 0x6a2e($t0)"),
                ("lbu", "$t2, 0x6a2f($t0)"),
                ("sll", "$t1, $t1, 0x18"),
                ("sll", "$t2, $t2, 0x10"),
                ("or", "$a2, $t1, $t2"),
                ("lui", "$t3, 0x8016"),
                ("lhu", "$t1, -0x194c($t3)"),
                ("nop", ""),
                ("or", "$a2, $a2, $t1"),
                ("lhu", "$t1, 0x6a36($t0)"),
                ("lw", "$t2, -0x1968($t3)"),
                ("lw", "$t0, -0x1964($t3)"),
                ("sll", "$a3, $t1, 0x10"),
                ("andi", "$t2, $t2, 0xff"),
                ("sll", "$t2, $t2, 8"),
                ("andi", "$t0, $t0, 0xff"),
                ("or", "$a3, $a3, $t2"),
                ("or", "$a3, $a3, $t0"),
                ("lui", "$a0, 0x8012"),
                ("addiu", "$a0, $a0, -0x3148"),
                ("lui", "$a1, 0x8003"),
                ("ori", "$a1, $a1, 0x7840"),
                ("jal", "0x800ccb9c"),
                ("nop", ""),
                ("lw", "$ra, 0x14($sp)"),
                ("nop", ""),
                ("jr", "$ra"),
                ("addiu", "$sp, $sp, 0x18"),
            ],
        ),
    ],
    "as-force": [
        (0x00013B6C, 1, [("nop", "")]),
        (0x0003590C, 1, [("nop", "")]),
        (0x000364A8, 2, [("jr", "$ra"), ("ori", "$v0, $zero, 1")]),
        (0x000366DC, 2, [("jr", "$ra"), ("nop", "")]),
    ],
    "7d-plus": AS_BYPASS_V2_DISASM,
    "7d-minolta-hc": AS_BYPASS_V2_DISASM,
    "7d-minolta-hc-v2": AS_BYPASS_V2_DISASM,
    "7d-night-amber": AS_BYPASS_V2_DISASM,
    "7d-night-amber-dim": [
        *AS_BYPASS_V2_DISASM,
        (
            PALETTE_LOADER_OFF,
            32,
            [
                ("addiu", "$sp, $sp, -8"),
                ("sw", "$ra, 4($sp)"),
                ("lui", "$v1, 0x8016"),
                ("lb", "$t8, -0x184f($v1)"),
                ("addiu", "$v1, $v1, -0x130c"),
                ("bltz", "$t8, 0x8003b0d0"),
                ("ori", "$t9, $zero, 7"),
                ("bne", "$a0, $t9, 0x8003b0c4"),
                ("sltu", "$t8, $t9, $a0"),
                ("lui", "$v1, 0x8003"),
                ("b", "0x8003b0d8"),
                ("ori", "$v1, $v1, 0xb180"),
                ("subu", "$a0, $a0, $t8"),
                ("lui", "$v1, 0x8003"),
                ("ori", "$v1, $v1, 0x6930"),
                ("sll", "$t8, $a0, 6"),
                ("addu", "$v1, $v1, $t8"),
                ("lui", "$t9, 0xa801"),
                ("ori", "$t9, $t9, 0xe010"),
                ("ori", "$a1, $zero, 0x10"),
                ("lw", "$t8, ($v1)"),
                ("addiu", "$v1, $v1, 4"),
                ("sw", "$t8, ($t9)"),
                ("addiu", "$a1, $a1, -1"),
                ("bnez", "$a1, 0x8003b0e4"),
                ("addiu", "$t9, $t9, 4"),
                ("jal", "0x800bb888"),
                ("nop", ""),
                ("lw", "$ra, 4($sp)"),
                ("nop", ""),
                ("jr", "$ra"),
                ("addiu", "$sp, $sp, 8"),
            ],
        ),
        (LIVE_REFRESH_HOOK_OFF, 2, [("j", "0x8003b140"), ("nop", "")]),
        (
            LIVE_REFRESH_TRAMP_OFF,
            15,
            [
                ("lui", "$v1, 0x8038"),
                ("lw", "$v1, 0x6a3c($v1)"),
                ("nop", ""),
                ("beqz", "$v1, 0x8003b170"),
                ("lui", "$a0, 0x8029"),
                ("lw", "$a0, 0x45c0($a0)"),
                ("nop", ""),
                ("sltiu", "$v1, $a0, 0xe"),
                ("beqz", "$v1, 0x8003b170"),
                ("nop", ""),
                ("jal", "0x8003b094"),
                ("nop", ""),
                ("ori", "$v0, $zero, 0"),
                ("j", "0x800d214c"),
                ("addiu", "$sp, $sp, 4"),
            ],
        ),
        (BRINDDISP_GET_OFF, 2, [("jr", "$ra"), ("ori", "$v0, $zero, 0")]),
        (ANTISHAKE_GET_OFF, 2, [("jr", "$ra"), ("ori", "$v0, $zero, 0")]),
    ],
}

SELF_CONTAINED_DUAL_THEME_DISASM = [
    (
        SELF_CONTAINED_LOADER_OFF,
        50,
        [
            ("addiu", "$sp, $sp, -8"),
            ("sw", "$ra, 4($sp)"),
            ("lui", "$v1, 0x8016"),
            ("lb", "$t8, -0x184f($v1)"),
            ("lui", "$t9, 0xa801"),
            ("ori", "$t9, $t9, 0xe010"),
            ("bgez", "$t8, 0x8003b0e0"),
            ("ori", "$a1, $zero, 0x10"),
            ("addiu", "$v1, $v1, -0x130c"),
            ("sll", "$t8, $a0, 6"),
            ("addu", "$v1, $v1, $t8"),
            ("lw", "$t8, ($v1)"),
            ("addiu", "$v1, $v1, 4"),
            ("sw", "$t8, ($t9)"),
            ("addiu", "$a1, $a1, -1"),
            ("bnez", "$a1, 0x8003b0c0"),
            ("addiu", "$t9, $t9, 4"),
            ("b", "0x8003b144"),
            ("nop", ""),
            ("lui", "$v0, 0x8004"),
            ("addu", "$v1, $v0, $a0"),
            ("lb", "$a2, -0x4dd4($v1)"),
            ("ori", "$a1, $zero, 0"),
            ("andi", "$t8, $a2, 0x7f"),
            ("addu", "$v1, $v0, $t8"),
            ("bgez", "$a2, 0x8003b11c"),
            ("sltiu", "$t8, $a1, 0xb"),
            ("beqz", "$t8, 0x8003b11c"),
            ("move", "$t8, $a1"),
            ("bnez", "$a1, 0x8003b124"),
            ("ori", "$a3, $zero, 8"),
            ("subu", "$a3, $a0, $a3"),
            ("b", "0x8003b124"),
            ("sltiu", "$t8, $a3, 1"),
            ("lbu", "$t8, -0x4e28($v1)"),
            ("addiu", "$v1, $v1, 1"),
            ("sll", "$t8, $t8, 2"),
            ("addu", "$t8, $v0, $t8"),
            ("lw", "$t8, -0x4e6c($t8)"),
            ("addiu", "$a1, $a1, 1"),
            ("sw", "$t8, ($t9)"),
            ("sltiu", "$a3, $a1, 0x10"),
            ("bnez", "$a3, 0x8003b0f8"),
            ("addiu", "$t9, $t9, 4"),
            ("jal", "0x800bb888"),
            ("nop", ""),
            ("lw", "$ra, 4($sp)"),
            ("nop", ""),
            ("jr", "$ra"),
            ("addiu", "$sp, $sp, 8"),
        ],
    ),
    (LIVE_REFRESH_HOOK_OFF, 2, [("j", "0x8003b15c"), ("nop", "")]),
    (
        SELF_CONTAINED_TRAMP_OFF,
        14,
        [
            ("lui", "$v1, 0x8038"),
            ("lw", "$v1, 0x6a3c($v1)"),
            ("lui", "$a0, 0x8029"),
            ("beqz", "$v1, 0x8003b188"),
            ("lw", "$a0, 0x45c0($a0)"),
            ("nop", ""),
            ("sltiu", "$v1, $a0, 0xe"),
            ("beqz", "$v1, 0x8003b188"),
            ("nop", ""),
            ("jal", "0x8003b094"),
            ("nop", ""),
            ("ori", "$v0, $zero, 0"),
            ("j", "0x800d214c"),
            ("addiu", "$sp, $sp, 4"),
        ],
    ),
]

DISASM_CHECKS["7d-mod"] = list(SELF_CONTAINED_DUAL_THEME_DISASM)
DISASM_CHECKS["7d-mod-no-as"] = [
    *AS_BYPASS_V2_DISASM,
    *SELF_CONTAINED_DUAL_THEME_DISASM,
    (BRINDDISP_GET_OFF, 2, [("jr", "$ra"), ("ori", "$v0, $zero, 0")]),
    (ANTISHAKE_GET_OFF, 2, [("jr", "$ra"), ("ori", "$v0, $zero, 0")]),
]
