#!/usr/bin/env python3
import hashlib
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_MIPS, CS_MODE_BIG_ENDIAN, CS_MODE_MIPS32, Cs

from fw_defs import (
    ALL_TARGETS,
    ANTISHAKE_GET_OFF,
    BASE_VA,
    BRINDDISP_GET_OFF,
    CLUT_BASE_OFF,
    DISASM_CHECKS,
    EXPECTED_APP_SIZE,
    EXPECTED_BRD_SHA256,
    FULL_THEME_PALETTES,
    LCD_BRIGHT_LUT_OFF,
    NIGHT_CLUT_BANK_OFF,
    NIGHT_PAL7_OFF,
    OUT_ROOT,
    RELEASE_TARGETS,
    RPU_SHARP_ENTRY_COUNT,
    RPU_SHARP_T1_PTR_OFF,
    RPU_SHARP_T2_PTR_OFF,
    RPU_SHARP_T3_PTR_OFF,
    RPU_TONE_CURVE_COUNT,
    RPU_TONE_PTR_TABLE_OFF,
    STOCK_APP,
    decode_self_contained_night_cluts,
    get_patches,
)


def disasm(data: bytes, offset: int, count: int) -> list[tuple[int, str, str, str]]:
    md = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN)
    out = []
    for insn in md.disasm(data[offset : offset + count * 4], BASE_VA + offset):
        out.append((insn.address, insn.bytes.hex(), insn.mnemonic, insn.op_str))
    return out


def expected_active_diffs(target: str, stock: bytes) -> dict[int, tuple[int, int]]:
    diffs: dict[int, tuple[int, int]] = {}
    for base, exp, rep, _ in get_patches(target, stock):
        for i in range(len(exp)):
            if exp[i] != rep[i]:
                diffs[base + i] = (exp[i], rep[i])
    return diffs


def check_clut_alpha_invariants(data: bytes, pal8_opaque: bool = False) -> list[str]:
    errors = []
    for idx in range(16):
        a = data[CLUT_BASE_OFF + idx * 4]
        if a != 0x08:
            errors.append(f"Palette 0[{idx}] alpha=0x{a:02x}, expected 0x08")
    for pal_id in range(1, 14):
        a0 = data[CLUT_BASE_OFF + pal_id * 64]
        exp_a0 = 0x08 if (pal8_opaque and pal_id == 8) else 0x00
        if a0 != exp_a0:
            errors.append(f"Palette {pal_id}[0] alpha=0x{a0:02x}, expected 0x{exp_a0:02x}")
    pal2_15 = data[CLUT_BASE_OFF + 2 * 64 + 15 * 4]
    if pal2_15 != 0x05:
        errors.append(f"Palette 2[15] alpha=0x{pal2_15:02x}, expected 0x05")
    pal11_12 = data[CLUT_BASE_OFF + 11 * 64 + 12 * 4]
    if pal11_12 != 0x05:
        errors.append(f"Palette 11[12] alpha=0x{pal11_12:02x}, expected 0x05")
    for idx in (0, 12, 13, 14):
        a = data[CLUT_BASE_OFF + 7 * 64 + idx * 4]
        if a != 0x00:
            errors.append(f"Palette 7[{idx}] alpha=0x{a:02x}, expected 0x00")
    pal7_15 = data[CLUT_BASE_OFF + 7 * 64 + 15 * 4]
    if pal7_15 != 0x08:
        errors.append(f"Palette 7[15] alpha=0x{pal7_15:02x}, expected 0x08")
    return errors


def check_clut_gamut_invariants(data: bytes) -> list[str]:
    errors = []
    for pal_id in range(14):
        base = CLUT_BASE_OFF + pal_id * 64
        for idx in range(16):
            alpha, cr, cb, y = data[base + idx * 4 : base + idx * 4 + 4]
            if alpha == 0:
                continue
            if not (49 <= cb <= 214 and 45 <= cr <= 255):
                errors.append(
                    f"Palette {pal_id}[{idx}] out of stock gamut: Y={y} Cb={cb} Cr={cr} (expect Cb=49..214, Cr=45..255)"
                )
    return errors


def check_night_clut_bank(data: bytes) -> list[str]:
    errors = []
    for slot_idx, pal_id in enumerate(FULL_THEME_PALETTES):
        base = NIGHT_CLUT_BANK_OFF + slot_idx * 64
        if pal_id == 0:
            for idx in range(16):
                a = data[base + idx * 4]
                if a != 0x08:
                    errors.append(f"Night bank Pal 0[{idx}] alpha=0x{a:02x}, expected 0x08")
        else:
            a0 = data[base]
            exp_a0 = 0x08 if pal_id == 8 else 0x00
            if a0 != exp_a0:
                errors.append(f"Night bank Pal {pal_id}[0] alpha=0x{a0:02x}, expected 0x{exp_a0:02x}")
        if pal_id == 2:
            a15 = data[base + 15 * 4]
            if a15 != 0x05:
                errors.append(f"Night bank Pal 2[15] alpha=0x{a15:02x}, expected 0x05")
        if pal_id == 11:
            a12 = data[base + 12 * 4]
            if a12 != 0x05:
                errors.append(f"Night bank Pal 11[12] alpha=0x{a12:02x}, expected 0x05")
        for idx in range(16):
            alpha, cr, cb, y = data[base + idx * 4 : base + idx * 4 + 4]
            if alpha == 0:
                continue
            if not (49 <= cb <= 214 and 45 <= cr <= 255):
                errors.append(
                    f"Night bank Pal {pal_id}[{idx}] out of stock gamut: Y={y} Cb={cb} Cr={cr} (expect Cb=49..214, Cr=45..255)"
                )
    for idx in range(16):
        alpha, cr, cb, y = data[NIGHT_PAL7_OFF + idx * 4 : NIGHT_PAL7_OFF + idx * 4 + 4]
        exp_a = 0x00 if idx in (0, 12, 13, 14) else 0x08
        if alpha != exp_a:
            errors.append(f"Night bank Pal 7[{idx}] alpha=0x{alpha:02x}, expected 0x{exp_a:02x}")
        if alpha != 0 and not (49 <= cb <= 214 and 45 <= cr <= 255):
            errors.append(
                f"Night bank Pal 7[{idx}] out of stock gamut: Y={y} Cb={cb} Cr={cr} (expect Cb=49..214, Cr=45..255)"
            )
    return errors


def check_self_contained_night_clut(data: bytes) -> list[str]:
    errors = []
    pals = decode_self_contained_night_cluts(data)
    for pal_id in range(14):
        pal = pals[pal_id]
        if pal_id == 0:
            for idx in range(16):
                a = pal[idx * 4]
                if a != 0x08:
                    errors.append(f"Compact night Pal 0[{idx}] alpha=0x{a:02x}, expected 0x08")
        elif pal_id == 7:
            for idx in range(16):
                a = pal[idx * 4]
                exp_a = 0x00 if idx in (0, 12, 13, 14) else 0x08
                if a != exp_a:
                    errors.append(f"Compact night Pal 7[{idx}] alpha=0x{a:02x}, expected 0x{exp_a:02x}")
        else:
            a0 = pal[0]
            exp_a0 = 0x08 if pal_id == 8 else 0x00
            if a0 != exp_a0:
                errors.append(f"Compact night Pal {pal_id}[0] alpha=0x{a0:02x}, expected 0x{exp_a0:02x}")
        if pal_id == 2 and pal[15 * 4] != 0x05:
            errors.append(f"Compact night Pal 2[15] alpha=0x{pal[15 * 4]:02x}, expected 0x05")
        if pal_id == 11 and pal[12 * 4] != 0x05:
            errors.append(f"Compact night Pal 11[12] alpha=0x{pal[12 * 4]:02x}, expected 0x05")
        for idx in range(16):
            alpha, cr, cb, y = pal[idx * 4 : idx * 4 + 4]
            if alpha == 0:
                continue
            if not (49 <= cb <= 214 and 45 <= cr <= 255):
                errors.append(
                    f"Compact night Pal {pal_id}[{idx}] out of stock gamut: Y={y} Cb={cb} Cr={cr} (expect Cb=49..214, Cr=45..255)"
                )
    return errors


def check_as_untouched(patched: bytes, stock: bytes) -> list[str]:
    errors = []
    protected_ranges = (
        ("Br driver", 0x034E00, 0x036980),
        ("get_BrInitOK gate", 0x013B6C, 0x013B70),
        ("BRINDDISP_get", BRINDDISP_GET_OFF, BRINDDISP_GET_OFF + 8),
        ("ANTISHAKE_get", ANTISHAKE_GET_OFF, ANTISHAKE_GET_OFF + 8),
    )
    for label, start, end in protected_ranges:
        if patched[start:end] != stock[start:end]:
            errors.append(f"{label} (0x{start:06x}..0x{end:06x}) modified in AS-enabled build")
    return errors


def check_dqt_invariants(data: bytes) -> list[str]:
    errors = []
    for table_idx in range(12):
        off = 0x0010A2BC + table_idx * 64
        for i, b in enumerate(data[off : off + 64]):
            if b == 0:
                errors.append(f"DQT table {table_idx} (0x{off:06x})[{i}] is 0")
    return errors


def check_exif_slots(data: bytes) -> list[str]:
    errors = []
    for off in (0x0011BEB8, 0x0011BEDC, 0x0011BEF4):
        slot = data[off : off + 21]
        if any(not (0x20 <= b <= 0x7E) for b in slot):
            errors.append(f"EXIF slot 0x{off:06x} contains non-printable ASCII: {slot!r}")
        if data[off + 21] != 0:
            errors.append(f"EXIF slot 0x{off:06x} missing NUL terminator at +21: 0x{data[off + 21]:02x}")
    return errors


def check_lcd_bright_lut(data: bytes) -> list[str]:
    errors = []
    for i, b in enumerate(data[LCD_BRIGHT_LUT_OFF : LCD_BRIGHT_LUT_OFF + 16]):
        if (b & 0x7F) > 0x28:
            errors.append(f"LCD bright LUT[{i}] magnitude 0x{b & 0x7f:02x} exceeds 0x28")
    return errors


def check_rpu_sharp_nr_tables(data: bytes) -> list[str]:
    errors = []
    for idx in range(RPU_SHARP_ENTRY_COUNT):
        va1 = struct.unpack_from(">I", data, RPU_SHARP_T1_PTR_OFF + idx * 4)[0]
        va2 = struct.unpack_from(">I", data, RPU_SHARP_T2_PTR_OFF + idx * 4)[0]
        va3 = struct.unpack_from(">I", data, RPU_SHARP_T3_PTR_OFF + idx * 4)[0]
        foff1, foff2, foff3 = va1 - BASE_VA, va2 - BASE_VA, va3 - BASE_VA
        if not (0 <= foff1 <= len(data) - 180):
            errors.append(f"RPU Sharp T1[{idx}] pointer 0x{va1:08x} out of bounds")
            continue
        if not (0 <= foff2 <= len(data) - 256):
            errors.append(f"RPU Sharp T2[{idx}] pointer 0x{va2:08x} out of bounds")
            continue
        if not (0 <= foff3 <= len(data) - 256):
            errors.append(f"RPU Sharp T3[{idx}] pointer 0x{va3:08x} out of bounds")
            continue
        t1 = data[foff1 : foff1 + 180]
        t2 = data[foff2 : foff2 + 256]
        t3 = data[foff3 : foff3 + 256]
        if t1[19] not in (0, 1, 3):
            errors.append(f"RPU Sharp T1[{idx}] offset 19={t1[19]}, expected in (0,1,3)")
        coring = struct.unpack_from(">H", t1, 78)[0]
        if coring not in (32, 64, 128, 256):
            errors.append(f"RPU Sharp T1[{idx}] offset 78..79={coring}, expected in (32,64,128,256)")
        if t1[179] not in (8, 16, 32):
            errors.append(f"RPU Sharp T1[{idx}] offset 179={t1[179]}, expected in (8,16,32)")
        if min(t2) < 1 or max(t2) > 47:
            errors.append(f"RPU Sharp T2[{idx}] range [{min(t2)}..{max(t2)}] outside [1..47]")
        if max(t2) != t1[111]:
            errors.append(f"RPU Sharp T2[{idx}] max={max(t2)} != T1[{idx}][111]={t1[111]}")
        if any(not (24 <= b <= 128) for b in t3):
            errors.append(f"RPU Shadow NR T3[{idx}] outside [24..128]")
        if any(t3[i] > t3[i + 1] for i in range(255)):
            errors.append(f"RPU Shadow NR T3[{idx}] is not monotonically non-decreasing")
        if t3[255] != 128:
            errors.append(f"RPU Shadow NR T3[{idx}][255]={t3[255]}, expected 128")
    return errors


def check_rpu_tone_curves(data: bytes) -> list[str]:
    errors = []
    for idx in range(RPU_TONE_CURVE_COUNT):
        va = struct.unpack_from(">I", data, RPU_TONE_PTR_TABLE_OFF + idx * 4)[0]
        foff = va - BASE_VA
        if not (0 <= foff <= len(data) - 256):
            errors.append(f"RPU tone curve[{idx}] pointer 0x{va:08x} out of bounds (foff=0x{foff:x})")
            continue
        curve = data[foff : foff + 256]
        total = sum(curve)
        if total != 4096:
            errors.append(f"RPU tone curve[{idx}] (0x{foff:06x}) sum={total}, expected 4096")
        zeros = [i for i, b in enumerate(curve) if b < 1]
        if zeros:
            errors.append(f"RPU tone curve[{idx}] (0x{foff:06x}) has zero entries at {zeros[:8]}")
    return errors


def check_br_stub_callers(data: bytes) -> list[str]:
    errors = []
    md = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN)
    branch_or_store = {
        "sb", "sh", "sw", "swl", "swr", "sc",
        "beq", "bne", "beqz", "bnez", "blez", "bgtz", "bltz", "bgez",
        "beql", "bnel", "beqzl", "bnezl", "blezl", "bgtzl", "bltzl", "bgezl",
    }
    for name, va in (
        ("BrCaptCtrl", 0x800377B4),
        ("BrHandler", 0x80036924),
        ("BrShutDown", 0x800376DC),
        ("BrCmd1c00", 0x80037964),
    ):
        jal_word = (0x03 << 26) | ((va >> 2) & 0x03FFFFFF)
        for off in range(0x100, 0xDD300, 4):
            if struct.unpack_from(">I", data, off)[0] != jal_word:
                continue
            post_off = off + 8
            for insn in md.disasm(data[post_off : post_off + 16], BASE_VA + post_off):
                m = insn.mnemonic
                ops = [p.strip() for p in insn.op_str.split(",")] if insn.op_str else []
                if m in ("jr", "jal", "jalr", "j"):
                    break
                if m in branch_or_store:
                    if any("$v0" in p for p in ops):
                        errors.append(
                            f"{name} caller at 0x{BASE_VA + off:08x} reads $v0 at 0x{insn.address:08x}: {m} {insn.op_str}"
                        )
                        break
                else:
                    if any("$v0" in p for p in ops[1:]):
                        errors.append(
                            f"{name} caller at 0x{BASE_VA + off:08x} reads $v0 at 0x{insn.address:08x}: {m} {insn.op_str}"
                        )
                        break
                    if ops and ops[0] == "$v0":
                        break
    return errors


def verify_target(target: str, patched_path: Path, stock: bytes) -> bool:
    if not patched_path.exists():
        print(f"ERROR: missing {patched_path}")
        return False
    patched = patched_path.read_bytes()

    if len(stock) != EXPECTED_APP_SIZE or len(patched) != EXPECTED_APP_SIZE:
        print(f"ERROR: size mismatch (stock={len(stock)}, patched={len(patched)})")
        return False

    if patched[:4] != bytes.fromhex("00007753"):
        print(f"ERROR: header[0] changed: {patched[:4].hex()}")
        return False

    actual_diffs = {i: (sb, pb) for i, (sb, pb) in enumerate(zip(stock, patched)) if sb != pb}
    expected = expected_active_diffs(target, stock)
    if actual_diffs != expected:
        print(f"ERROR: byte diff mismatch for {target}")
        print("  expected count:", len(expected), "actual count:", len(actual_diffs))
        only_exp = sorted(set(expected) - set(actual_diffs))[:16]
        only_act = sorted(set(actual_diffs) - set(expected))[:16]
        if only_exp:
            print("  only in expected:", [hex(k) for k in only_exp])
        if only_act:
            print("  only in actual:  ", [hex(k) for k in only_act])
        return False

    invariant_errors = (
        check_clut_alpha_invariants(patched, pal8_opaque=(target in ("7d-mod", "7d-mod-no-as", "7d-night-amber-dim")))
        + check_clut_gamut_invariants(patched)
        + (check_night_clut_bank(patched) if target == "7d-night-amber-dim" else [])
        + (check_self_contained_night_clut(patched) if target in ("7d-mod", "7d-mod-no-as") else [])
        + (check_as_untouched(patched, stock) if target == "7d-mod" else [])
        + check_dqt_invariants(patched)
        + check_exif_slots(patched)
        + check_lcd_bright_lut(patched)
        + check_rpu_tone_curves(patched)
        + check_rpu_sharp_nr_tables(patched)
        + check_br_stub_callers(patched)
    )
    if invariant_errors:
        for err in invariant_errors:
            print(f"ERROR: {err}")
        return False

    brd_path = patched_path.parent / "km023.brd"
    if not brd_path.exists():
        print(f"ERROR: missing {brd_path}")
        return False
    brd_sha = hashlib.sha256(brd_path.read_bytes()).hexdigest()
    if brd_sha != EXPECTED_BRD_SHA256:
        print(f"ERROR: km023.brd sha256 mismatch: {brd_sha}")
        return False

    print(f"VERIFY OK: {target} ({patched_path})")
    print(f"  header[0]: {patched[:4].hex()} (preserved)")
    print(f"  header[1]: {patched[4:8].hex()}")
    print(f"  diff bytes: {len(actual_diffs)}")
    print(f"  sha256: {hashlib.sha256(patched).hexdigest()}")

    for off, count, expect_insns in DISASM_CHECKS.get(target, []):
        ctx_off = off - 16
        ctx_cnt = count + 8
        print(f"  disasm context around file 0x{off:08x} (VA 0x{BASE_VA + off:08x}):")
        print("    [patched]")
        for va, hx, m, op in disasm(patched, ctx_off, ctx_cnt):
            mark = ">" if BASE_VA + off <= va < BASE_VA + off + count * 4 else " "
            print(f"    {mark} 0x{va:08x}: {hx:8s}  {m:8s} {op}")
        got = [(m, op) for _, _, m, op in disasm(patched, off, count)]
        if got != expect_insns:
            print(f"ERROR: disasm mismatch at 0x{off:08x}: expected {expect_insns}, got {got}")
            return False

    print("  CLUT, DQT, EXIF, LCD LUT, RPU curves, RPU sharp/NR & Br caller invariants OK")
    print(f"  km023.brd sha256 OK: {brd_sha}")
    return True


def main() -> int:
    stock = STOCK_APP.read_bytes()
    if len(sys.argv) == 2 and sys.argv[1] == "--all":
        ok = True
        for target in RELEASE_TARGETS:
            if not verify_target(target, OUT_ROOT / target / "km023.app", stock):
                ok = False
        return 0 if ok else 1

    if len(sys.argv) == 2 and sys.argv[1] == "--all-legacy":
        ok = True
        for target in ALL_TARGETS:
            if not verify_target(target, OUT_ROOT / target / "km023.app", stock):
                ok = False
        return 0 if ok else 1

    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} --all | --all-legacy | <{'|'.join(ALL_TARGETS)}> <patched_km023.app>")
        return 1
    target = sys.argv[1]
    patched_path = Path(sys.argv[2])
    if target not in ALL_TARGETS:
        print(f"ERROR: unknown target {target}")
        return 1
    return 0 if verify_target(target, patched_path, stock) else 1


if __name__ == "__main__":
    raise SystemExit(main())
