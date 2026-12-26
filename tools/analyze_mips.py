#!/usr/bin/env python3
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_MIPS, CS_MODE_BIG_ENDIAN, CS_MODE_MIPS32, Cs

from fw_defs import BASE_VA, CLUT_BASE_OFF

FW_PATH = Path(__file__).resolve().parent.parent / "firmware" / "stock" / "extracted" / "7dv110" / "km023.app"
DEFAULT_BASE = BASE_VA
CODE_START = 0x00000100
CODE_END = 0x000DD300


def load_fw() -> bytes:
    return FW_PATH.read_bytes()


def read_cstr(data: bytes, file_off: int, max_len: int = 80) -> str | None:
    if file_off < 0 or file_off >= len(data):
        return None
    end = data.find(b"\x00", file_off, min(len(data), file_off + max_len))
    if end == -1:
        end = min(len(data), file_off + max_len)
    raw = data[file_off:end]
    if len(raw) < 2:
        return None
    if all(b in (9, 10, 13) or 32 <= b < 127 for b in raw):
        return raw.decode("ascii").replace("\n", "\\n").replace("\r", "\\r")
    return None


def make_cs() -> Cs:
    md = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN)
    md.detail = False
    return md


def cmd_base(data: bytes) -> None:
    targets = [
        0x000DD58C,
        0x00109DBC,
        0x0010B987,
        0x0011BF10,
        0x0010C68B,
        0x0011BED8,
        0x0011BEE8,
        0x0011BEFC,
        0x0010BA60,
        0x0010D19C,
    ]
    md = make_cs()
    # Test delta where VA = 0x80000000 + file_off + delta
    # Use rawMIPS instruction scan for lui/addiu pairs (much faster than capstone)
    words = struct.unpack_from(f">{(CODE_END - CODE_START)//4}I", data, CODE_START)
    pairs = []
    reg_hi: dict[int, int] = {}
    for idx, w in enumerate(words):
        op = (w >> 26) & 0x3F
        rs = (w >> 21) & 0x1F
        rt = (w >> 16) & 0x1F
        imm = w & 0xFFFF
        if op == 0x0F:  # lui
            if 0x8000 <= imm <= 0x8030:
                reg_hi[rt] = imm << 16
        elif op == 0x09:  # addiu
            if rs in reg_hi:
                simm = imm - 0x10000 if imm & 0x8000 else imm
                va = (reg_hi[rs] + simm) & 0xFFFFFFFF
                pairs.append(va)
        elif op == 0x0D:  # ori
            if rs in reg_hi:
                va = (reg_hi[rs] | imm) & 0xFFFFFFFF
                pairs.append(va)
        elif op in (0x02, 0x03, 0x00):
            if op == 0x00 and (w & 0x3F) == 0x08 and rs == 31:
                reg_hi.clear()
    pair_set = set(pairs)
    print(f"Collected {len(pairs)} lui+addiu/ori VAs ({len(pair_set)} unique) in code region")
    # Score deltas around -0x200..+0x200 aligned to 4
    best = []
    for delta in range(-0x200, 0x204, 4):
        hits = 0
        # Check exact string starts in 0xdd500..0x120000
        for s_off in range(0x0DD580, 0x11C100):
            if data[s_off - 1] == 0 and 32 <= data[s_off] < 127:
                va = 0x80000000 + s_off + delta
                if va in pair_set:
                    hits += 1
        if hits > 0:
            best.append((hits, delta))
    best.sort(reverse=True)
    print("Top VA deltas (VA = 0x80000000 + file_off + delta):")
    for hits, delta in best[:10]:
        print(f"  delta = {delta:+#x} (base = 0x{0x80000000 + delta:08x}): {hits} string-start hits")


def scan_xrefs(data: bytes, target_va: int, base: int) -> list[tuple[int, int, str]]:
    hi_exact = (target_va >> 16) & 0xFFFF
    hi_adj = ((target_va + 0x8000) >> 16) & 0xFFFF
    lo_s = target_va & 0xFFFF
    words = struct.unpack_from(f">{(CODE_END - CODE_START)//4}I", data, CODE_START)
    reg_hi: dict[int, tuple[int, int]] = {}
    hits = []
    for idx, w in enumerate(words):
        foff = CODE_START + idx * 4
        op = (w >> 26) & 0x3F
        rs = (w >> 21) & 0x1F
        rt = (w >> 16) & 0x1F
        imm = w & 0xFFFF
        if op == 0x0F:  # lui
            if imm in (hi_exact, hi_adj):
                reg_hi[rt] = (foff, imm << 16)
            elif rt in reg_hi:
                del reg_hi[rt]
        elif op == 0x09:  # addiu
            if rs in reg_hi:
                simm = imm - 0x10000 if imm & 0x8000 else imm
                va = (reg_hi[rs][1] + simm) & 0xFFFFFFFF
                if va == target_va:
                    hits.append((foff, base + foff, f"addiu r{rt}, r{rs}, {simm:#x} (lui@0x{reg_hi[rs][0]:x})"))
        elif op == 0x0D:  # ori
            if rs in reg_hi:
                va = (reg_hi[rs][1] | imm) & 0xFFFFFFFF
                if va == target_va:
                    hits.append((foff, base + foff, f"ori r{rt}, r{rs}, {imm:#x} (lui@0x{reg_hi[rs][0]:x})"))
        elif op == 0x00 and (w & 0x3F) == 0x08 and rs == 31:
            reg_hi.clear()
        elif op == 0x03:  # jal clobbers caller-saved; keep small state or clear
            pass
    return hits


def cmd_xrefs(data: bytes, foff_hex: str, base: int) -> None:
    foff = int(foff_hex, 16)
    target_va = base + foff
    s = read_cstr(data, foff)
    print(f"Xrefs to file 0x{foff:08x} (VA 0x{target_va:08x}) str={s!r}:")
    hits = scan_xrefs(data, target_va, base)
    if not hits:
        print("  (none)")
    for h_foff, h_va, desc in hits:
        print(f"  file 0x{h_foff:08x} (VA 0x{h_va:08x}): {desc}")


def cmd_disasm(data: bytes, foff_hex: str, count: int, base: int) -> None:
    foff = int(foff_hex, 16)
    va_start = base + foff
    code = data[foff : foff + count * 4]
    md = make_cs()
    reg_hi: dict[int, int] = {}
    for insn in md.disasm(code, va_start):
        note = ""
        m = insn.mnemonic
        ops = insn.op_str
        if m == "lui":
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2:
                try:
                    reg_hi[parts[0]] = int(parts[1], 0) << 16
                except ValueError:
                    pass
        elif m in ("addiu", "ori"):
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 3 and parts[1] in reg_hi:
                try:
                    imm = int(parts[2], 0)
                    if m == "addiu":
                        addr = (reg_hi[parts[1]] + imm) & 0xFFFFFFFF
                    else:
                        addr = (reg_hi[parts[1]] | imm) & 0xFFFFFFFF
                    if base <= addr < base + len(data):
                        s = read_cstr(data, addr - base)
                        if s:
                            note = f"  ; 0x{addr:08x} \"{s}\""
                        else:
                            note = f"  ; 0x{addr:08x} (file 0x{addr-base:x})"
                    if parts[0] != parts[1]:
                        reg_hi.pop(parts[0], None)
                    else:
                        reg_hi[parts[0]] = addr
                except ValueError:
                    pass
        elif m in ("lw", "lhu", "lbu", "lh", "lb", "sw", "sh", "sb"):
            rm = re.match(r"([^,]+),\s*(-?(?:0x)?[0-9a-fA-F]+)\(([^)]+)\)", ops)
            if rm and rm.group(3) in reg_hi:
                imm = int(rm.group(2), 0)
                addr = (reg_hi[rm.group(3)] + imm) & 0xFFFFFFFF
                note = f"  ; [0x{addr:08x}]"
        elif m == "jr" and ops == "$ra":
            note = "  ; --- RET ---"
            reg_hi.clear()
        f = insn.address - base
        print(f"  0x{insn.address:08x} ({f:06x}):  {insn.bytes.hex():8s}  {m:8s} {ops}{note}")


def cmd_callers(data: bytes, va_hex: str, base: int) -> None:
    target_va = int(va_hex, 16)
    jal = (0x03 << 26) | ((target_va >> 2) & 0x03FFFFFF)
    md = make_cs()
    print(f"Callers of 0x{target_va:08x}:")
    found = 0
    for off in range(CODE_START, CODE_END, 4):
        w = struct.unpack_from(">I", data, off)[0]
        if w == jal:
            found += 1
            print(f"  call @ VA 0x{base + off:08x} (file 0x{off:06x}):")
            for insn in md.disasm(data[off : off + 24], base + off):
                print(f"    0x{insn.address:08x}: {insn.mnemonic:8s} {insn.op_str}")
    if found == 0:
        print("  (none)")


def cmd_tables(data: bytes) -> None:
    print(f"CLUT base: 0x{CLUT_BASE_OFF:06x} (14 palettes x 64 bytes)")
    print("LCD DispIC reg 0x8e brightness LUT (0x15d7e4..0x15d7f4):")
    for idx, b in enumerate(data[0x15D7E4:0x15D7F4]):
        mag = b & 0x7F
        signed = mag if (b & 0x80) else -mag
        print(f"  [{idx:2d}] 0x{b:02x} -> {signed:+d}")

    print("JPEG DQT pairs:")
    dqt_offs = [0x10A2BC, 0x10A33C, 0x10A3BC, 0x10A43C, 0x10A4BC, 0x10A53C]
    for idx, off in enumerate(dqt_offs):
        luma = data[off : off + 64]
        chroma = data[off + 64 : off + 128]
        print(
            f"  pair {idx} 0x{off:06x}: Luma min={min(luma)} max={max(luma)}, "
            f"Chroma min={min(chroma)} max={max(chroma)}"
        )

    print("RPU Contrast/Tone pointer table (0x1675b4, first 17 non-zero):")
    for i in range(17):
        ptr = struct.unpack_from(">I", data, 0x1675B4 + i * 4)[0]
        if ptr == 0:
            break
        print(f"  [{i:2d}] 0x{ptr:08x}")

    print("RPU Sharpness pointer table (0x167410, first 16):")
    for i in range(16):
        ptr = struct.unpack_from(">I", data, 0x167410 + i * 4)[0]
        print(f"  [{i:2d}] 0x{ptr:08x}")


def cmd_strings(data: bytes, pattern: str) -> None:
    rx = re.compile(pattern.encode("ascii"), re.IGNORECASE)
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        if rx.search(m.group(0)):
            print(f"  0x{m.start():08x}: {m.group(0).decode('ascii', 'ignore')}")


def main() -> int:
    if len(sys.argv) < 2:
        print(
            f"Usage: {sys.argv[0]} base | xrefs <foff> [base] | disasm <foff> <count> [base] "
            "| callers <va_hex> [base] | tables | strings <regex>"
        )
        return 1
    data = load_fw()
    cmd = sys.argv[1]
    if cmd == "base":
        cmd_base(data)
    elif cmd == "xrefs":
        base = int(sys.argv[3], 16) if len(sys.argv) > 3 else DEFAULT_BASE
        cmd_xrefs(data, sys.argv[2], base)
    elif cmd == "disasm":
        count = int(sys.argv[3]) if len(sys.argv) > 3 else 40
        base = int(sys.argv[4], 16) if len(sys.argv) > 4 else DEFAULT_BASE
        cmd_disasm(data, sys.argv[2], count, base)
    elif cmd == "callers":
        base = int(sys.argv[3], 16) if len(sys.argv) > 3 else DEFAULT_BASE
        cmd_callers(data, sys.argv[2], base)
    elif cmd == "tables":
        cmd_tables(data)
    elif cmd == "strings":
        cmd_strings(data, sys.argv[2])
    else:
        print(f"Unknown command: {cmd}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
