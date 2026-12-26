#!/usr/bin/env python3
import hashlib
import math
import re
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path


def hexdump(data: bytes, base: int = 0) -> str:
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {base + off:08x}: {hex_part}  |{asc_part}|")
    return "\n".join(lines)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def crc16_ccitt(data: bytes, init: int = 0xFFFF) -> int:
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def crc16_ibm(data: bytes, init: int = 0x0000) -> int:
    crc = init
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc


def extract_ascii_strings(data: bytes, min_len: int = 4) -> list[tuple[int, str]]:
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append((m.start(), m.group(0).decode("ascii", errors="ignore")))
    return out


def extract_utf16_strings(data: bytes, endian: str = "le", min_len: int = 4) -> list[tuple[int, str]]:
    pat = rb"(?:[\x20-\x7e]\x00){%d,}" % min_len if endian == "le" else rb"(?:\x00[\x20-\x7e]){%d,}" % min_len
    codec = "utf-16-le" if endian == "le" else "utf-16-be"
    out = []
    for m in re.finditer(pat, data):
        out.append((m.start(), m.group(0).decode(codec, errors="ignore")))
    return out


def check_compression_magic(data: bytes) -> None:
    magics = [
        (b"\x1f\x8b", "gzip"),
        (b"\x78\x9c", "zlib-default"),
        (b"\x78\xda", "zlib-best"),
        (b"\x78\x01", "zlib-fast"),
        (b"\x5d\x00\x00", "LZMA"),
        (b"LZSS", "LZSS"),
        (b"LZH", "LZH"),
        (b"BZh", "bzip2"),
        (b"PK\x03\x04", "ZIP"),
        (b"\x89PNG", "PNG"),
        (b"BM", "BMP"),
    ]
    print("Magic byte hits (first 64 KB):")
    found = False
    head = data[:65536]
    for sig, name in magics:
        idx = head.find(sig)
        if idx != -1:
            print(f"  0x{idx:08x}: {name} ({sig.hex()})")
            found = True
    if not found:
        print("  (none)")


def probe_checksums(data: bytes) -> None:
    print("Checksum probes:")
    n = len(data)
    candidates = {}
    for label, start in [("head", 0), ("tail", max(0, n - 64))]:
        seg = data[start : start + 64]
        for off in range(0, len(seg) - 3, 2):
            val16_le = struct.unpack_from("<H", seg, off)[0]
            val16_be = struct.unpack_from(">H", seg, off)[0]
            candidates.setdefault(val16_le, []).append(f"{label}+0x{off:02x} (u16le)")
            candidates.setdefault(val16_be, []).append(f"{label}+0x{off:02x} (u16be)")
            if off + 4 <= len(seg) and (off % 4 == 0 or off % 2 == 0):
                val32_le = struct.unpack_from("<I", seg, off)[0]
                val32_be = struct.unpack_from(">I", seg, off)[0]
                candidates.setdefault(val32_le, []).append(f"{label}+0x{off:02x} (u32le)")
                candidates.setdefault(val32_be, []).append(f"{label}+0x{off:02x} (u32be)")

    slices = [
        ("full", data),
        ("skip_4", data[4:]),
        ("skip_8", data[8:]),
        ("skip_16", data[16:]),
        ("skip_32", data[32:]),
        ("skip_64", data[64:]),
        ("trim_tail_2", data[:-2]),
        ("trim_tail_4", data[:-4]),
        ("trim_tail_8", data[:-8]),
        ("trim_tail_16", data[:-16]),
        ("skip_4_trim_4", data[4:-4]),
        ("skip_8_trim_4", data[8:-4]),
        ("skip_16_trim_4", data[16:-4]),
        ("skip_32_trim_4", data[32:-4]),
        ("skip_64_trim_4", data[64:-4]),
    ]
    hits = 0
    for sname, buf in slices:
        if len(buf) < 4:
            continue
        sum8 = sum(buf) & 0xFFFFFFFF
        crc32 = zlib.crc32(buf) & 0xFFFFFFFF
        crc16c = crc16_ccitt(buf, 0xFFFF)
        crc16c0 = crc16_ccitt(buf, 0x0000)
        crc16i = crc16_ibm(buf, 0x0000)
        crc16if = crc16_ibm(buf, 0xFFFF)
        tests = [
            ("sum8_u32", sum8),
            ("neg_sum8_u32", (-sum8) & 0xFFFFFFFF),
            ("crc32", crc32),
            ("crc16_ccitt_ffff", crc16c),
            ("crc16_ccitt_0000", crc16c0),
            ("crc16_ibm_0000", crc16i),
            ("crc16_ibm_ffff", crc16if),
        ]
        if len(buf) % 2 == 0:
            u16le = sum(struct.unpack(f"<{len(buf)//2}H", buf)) & 0xFFFFFFFF
            u16be = sum(struct.unpack(f">{len(buf)//2}H", buf)) & 0xFFFFFFFF
            tests.extend([
                ("sum16le_u32", u16le),
                ("sum16le_u16", u16le & 0xFFFF),
                ("sum16be_u32", u16be),
                ("sum16be_u16", u16be & 0xFFFF),
            ])
        if len(buf) % 4 == 0:
            u32le = sum(struct.unpack(f"<{len(buf)//4}I", buf)) & 0xFFFFFFFF
            u32be = sum(struct.unpack(f">{len(buf)//4}I", buf)) & 0xFFFFFFFF
            tests.extend([
                ("sum32le", u32le),
                ("sum32be", u32be),
            ])
        for tname, val in tests:
            if val in (0, 0xFFFFFFFF, 0xFFFF):
                continue
            if val in candidates:
                print(f"  MATCH {sname} {tname} = 0x{val:08x} at {candidates[val]}")
                hits += 1
    if hits == 0:
        print("  (no direct header/tail matches in first/last 64 bytes)")


def isa_heuristics(data: bytes) -> None:
    print("ISA heuristics:")
    n = len(data)
    # 1. ARM32: top nibble of every 4th byte often 0xe (unconditional)
    if n >= 64:
        b3 = Counter(data[i] >> 4 for i in range(3, min(n, 200000), 4))
        total = sum(b3.values())
        arm_e = b3[0xE] / total if total else 0
        print(f"  ARM32 cond=0xE ratio (byte+3): {arm_e:.3f}")
        # ARM push/pop patterns: 0xe92d / 0xe8bd
        arm_push_le = data.count(b"\x2d\xe9")
        arm_pop_le = data.count(b"\xbd\xe8")
        arm_push_be = data.count(b"\xe9\x2d")
        arm_pop_be = data.count(b"\xe8\xbd")
        print(f"  ARM STMDB/LDMIA: LE=({arm_push_le},{arm_pop_le}) BE=({arm_push_be},{arm_pop_be})")
        # Thumb push {..,lr} = 0xb5xx, pop {..,pc} = 0xbdxx
        th_push_le = sum(1 for i in range(1, n, 2) if data[i] == 0xB5)
        th_pop_le = sum(1 for i in range(1, n, 2) if data[i] == 0xBD)
        print(f"  Thumb PUSH/POP (LE): ({th_push_le},{th_pop_le})")
        # SuperH RTS = 0x000b, NOP = 0x0009, STS.L PR,@-R15 = 0x4f22, LDS.L @R15+,PR = 0x4f26
        sh_rts_be = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x00 and data[i + 1] == 0x0B)
        sh_rts_le = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x0B and data[i + 1] == 0x00)
        sh_sts_be = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x4F and data[i + 1] == 0x22)
        sh_sts_le = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x22 and data[i + 1] == 0x4F)
        sh_lds_be = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x4F and data[i + 1] == 0x26)
        sh_lds_le = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x26 and data[i + 1] == 0x4F)
        print(f"  SuperH RTS/STS/LDS: BE=({sh_rts_be},{sh_sts_be},{sh_lds_be}) LE=({sh_rts_le},{sh_sts_le},{sh_lds_le})")
        # MIPS JR $ra = 0x03e00008, NOP = 0x00000000
        mips_jr_be = data.count(b"\x03\xe0\x00\x08")
        mips_jr_le = data.count(b"\x08\x00\xe0\x03")
        print(f"  MIPS JR $ra: BE={mips_jr_be} LE={mips_jr_le}")
        # NEC V850 JMP [LP] = 0x007f (LE: 7f 00), NOP = 0x0000, PREPARE/DISPOSE
        v850_jmp_lp_le = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x7F and data[i + 1] == 0x00)
        v850_jmp_lp_be = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x00 and data[i + 1] == 0x7F)
        print(f"  NEC V850 JMP [LP]: LE={v850_jmp_lp_le} BE={v850_jmp_lp_be}")
        # Renesas H8S/H8 RTS = 0x5470
        h8_rts_be = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x54 and data[i + 1] == 0x70)
        print(f"  H8/H8S RTS (54 70): {h8_rts_be}")
        # Fujitsu FR RET = 0x9720, ST RP,@-R15 = 0x1700 (approx), ENTER = 0x0f8x
        fr_ret_be = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x97 and data[i + 1] == 0x20)
        fr_ret_le = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x20 and data[i + 1] == 0x97)
        print(f"  Fujitsu FR RET (97 20): BE={fr_ret_be} LE={fr_ret_le}")
        # M16C/R8C RTS = 0xf3
        # Blackfin/ColdFire/m68k RTS = 0x4e75
        m68k_rts = sum(1 for i in range(0, n - 1, 2) if data[i] == 0x4E and data[i + 1] == 0x75)
        print(f"  m68k/ColdFire RTS (4e 75): {m68k_rts}")
        # PowerPC BLR = 0x4e800020
        ppc_blr_be = data.count(b"\x4e\x80\x00\x20")
        ppc_blr_le = data.count(b"\x20\x00\x80\x4e")
        print(f"  PowerPC BLR: BE={ppc_blr_be} LE={ppc_blr_le}")


def inspect_file(path: Path) -> None:
    data = path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    print("=" * 72)
    print(f"FILE: {path}")
    print(f"SIZE: {len(data)} bytes (0x{len(data):x})")
    print(f"SHA256: {sha}")
    print(f"OVERALL ENTROPY: {shannon_entropy(data):.4f} bits/byte")
    print()

    print("FIRST 256 BYTES:")
    print(hexdump(data[:256], 0))
    print()

    if len(data) > 256:
        tail_start = max(256, len(data) - 256)
        print(f"LAST 256 BYTES (from 0x{tail_start:08x}):")
        print(hexdump(data[tail_start:], tail_start))
        print()

    if len(data) >= 4096:
        block = 4096
        ents = [shannon_entropy(data[i : i + block]) for i in range(0, len(data), block)]
        print(f"4KB BLOCK ENTROPY: min={min(ents):.3f} max={max(ents):.3f} avg={sum(ents)/len(ents):.3f}")
        print("Entropy histogram (0-1, 1-2, ..., 7-8):")
        hist = [0] * 8
        for e in ents:
            idx = min(7, int(e))
            hist[idx] += 1
        for i, c in enumerate(hist):
            print(f"  [{i},{i+1}): {c:4d} blocks ({c*block//1024:4d} KB)")
        # Show transitions of >= 1.5 bits/byte
        print("Notable entropy blocks (first 16 and last 8):")
        idxs = list(range(min(16, len(ents)))) + list(range(max(16, len(ents) - 8), len(ents)))
        for idx in idxs:
            bar = "#" * int(ents[idx] * 4)
            print(f"  0x{idx*block:08x}: {ents[idx]:.2f} {bar}")
        print()

    check_compression_magic(data)
    print()
    probe_checksums(data)
    print()
    isa_heuristics(data)
    print()

    keywords = re.compile(
        r"(1\.10|1\.00|km023|minolta|konica|ver\b|alpha|dynax|maxxum|d7d|a7d|"
        r"shake|gyro|ccd|piezo|hall|err|error|shutter|lock|"
        r"update|flash|sum|crc|\.brd|\.app|card|"
        r"tron|itron|vxworks|nucleus|threadx|ucos|gcc|ghs|iar|hitachi|renesas|nec|fujitsu|arm|mips|sh-)",
        re.IGNORECASE,
    )
    ascii_s = extract_ascii_strings(data, 4)
    print(f"Total ASCII strings (>=4): {len(ascii_s)}")
    interesting = [(o, s) for o, s in ascii_s if keywords.search(s)]
    print(f"Interesting ASCII strings ({len(interesting)}, showing up to 80):")
    for o, s in interesting[:80]:
        print(f"  0x{o:08x}: {s[:100]}")
    print()

    u16le = extract_utf16_strings(data, "le", 4)
    u16be = extract_utf16_strings(data, "be", 4)
    print(f"Total UTF-16 strings (>=4): LE={len(u16le)} BE={len(u16be)}")
    for label, arr in [("LE", u16le), ("BE", u16be)]:
        hits = [(o, s) for o, s in arr if keywords.search(s)]
        if hits:
            print(f"  Interesting UTF-16{label} ({len(hits)}, up to 20):")
            for o, s in hits[:20]:
                print(f"    0x{o:08x}: {s[:100]}")
    print()


def main() -> int:
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <file> [<file>...]")
        return 1
    for arg in sys.argv[1:]:
        inspect_file(Path(arg))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
