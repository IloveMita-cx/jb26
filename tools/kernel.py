"""kernelcache 处理：IM4P 解封装 → 解压 → Mach-O 解析 → 提符号。

设计原则：任何一步都自校验（大小、魔数），失败就明确报错并给出替代手段，
不做"看起来成功"的假解析——偏移错一个字节，链子就是 panic。

用法：
  python kernel.py unwrap  out/kernelcache.raw -o out/kernelcache.bin
  python kernel.py info    out/kernelcache.bin
  python kernel.py symbols out/kernelcache.bin --grep amfi,codesign,pmap
  python kernel.py selftest
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

MACHO_MAGIC_64 = 0xFEEDFACF
MACHO_MAGIC_64_LE = 0xCFFAEDFE


# ---------------------------------------------------------------------------
# IM4P
# ---------------------------------------------------------------------------


def unwrap_im4p(blob: bytes) -> Tuple[str, bytes]:
    """返回 (类型字符串, 载荷)。kernelcache 的类型通常是 'krnl'。"""
    if not blob.startswith(b"IM4P"):
        raise ValueError("不是 IM4P 容器（开头不是 IM4P）")
    pos = 4
    # ASN.1 风格：长度用不定长编码
    def read_len(p: int) -> Tuple[int, int]:
        first = blob[p]
        p += 1
        if first < 0x80:
            return first, p
        n = first & 0x7F
        val = int.from_bytes(blob[p:p + n], "big")
        return val, p + n

    type_len, pos = read_len(pos)
    type_str = blob[pos:pos + type_len].decode("ascii", "replace")
    pos += type_len
    payload_len, pos = read_len(pos)
    payload = blob[pos:pos + payload_len]
    if len(payload) != payload_len:
        raise ValueError("IM4P 载荷长度不符：声明 %d，实际 %d" % (payload_len, len(payload)))
    return type_str, payload


# ---------------------------------------------------------------------------
# 解压（Apple LZSS，kernelcache 的 'complzss'）
# ---------------------------------------------------------------------------


def _lzss_decode(src: bytes, out_size: int) -> bytes:
    """Apple kernelcache 的 LZSS 变体。输出长度必须等于 out_size。"""
    out = bytearray()
    i = 0
    n = len(src)
    while len(out) < out_size:
        if i >= n:
            break
        flags = src[i]
        i += 1
        for bit in range(8):
            if len(out) >= out_size:
                break
            if flags & (0x80 >> bit):
                if i >= n:
                    break
                out.append(src[i])
                i += 1
            else:
                if i + 1 >= n:
                    break
                b0, b1 = src[i], src[i + 1]
                i += 2
                # 长度 3..18，距离 1..4095（kernelcache 的经典编码）
                length = (b1 & 0x0F) + 3
                distance = ((b1 & 0xF0) << 4) | b0
                if distance == 0:
                    continue
                start = len(out) - distance
                if start < 0:
                    raise ValueError("LZSS 距离越界：out=%d dist=%d" % (len(out), distance))
                for k in range(length):
                    out.append(out[start + k])
    return bytes(out[:out_size])


def decompress(payload: bytes) -> bytes:
    """识别压缩方式并解开；解完做魔数校验。"""
    sig_pos = payload.find(b"complzss")
    if sig_pos < 0:
        # 已是裸 Mach-O
        if payload[:4] in (struct.pack("<I", MACHO_MAGIC_64), struct.pack("<I", MACHO_MAGIC_64_LE)):
            return payload
        raise ValueError("既不认识 complzss，也不是 Mach-O；可能用了 LZFSE，请用 `ipsw extract --kernel`")

    hdr = payload[sig_pos:sig_pos + 16]
    out_size, comp_size = struct.unpack_from(">II", hdr, 8)
    body = payload[sig_pos + 16:sig_pos + 16 + comp_size]
    data = _lzss_decode(body, out_size)
    if len(data) != out_size:
        raise ValueError("解压长度不符：期望 %d，得到 %d（多半是 LZSS 变体不同，改用 ipsw 工具）" % (out_size, len(data)))
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MACHO_MAGIC_64:
        raise ValueError("解压结果魔数不对（0x%08x），不是 64 位 Mach-O" % magic)
    return data


# ---------------------------------------------------------------------------
# Mach-O
# ---------------------------------------------------------------------------


class MachO:
    def __init__(self, data: bytes):
        self.data = data
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic != MACHO_MAGIC_64:
            raise ValueError("不是 64 位 little-endian Mach-O（magic=0x%08x）" % magic)
        (
            self.cputype, self.cpusubtype, self.filetype, self.ncmds,
            self.sizeofcmds, self.flags, _reserved,
        ) = struct.unpack_from("<iiIIIII", data, 4)
        self.segments: List[Dict[str, object]] = []
        self.symtab: Optional[Tuple[int, int, int, int]] = None
        self._parse_load_commands()

    def _parse_load_commands(self) -> None:
        off = 32
        for _ in range(self.ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.data, off)
            if cmdsize < 8:
                break
            if cmd == 0x19:  # LC_SEGMENT_64
                name = self.data[off + 8:off + 24].rstrip(b"\x00").decode("ascii", "replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", self.data, off + 24)
                self.segments.append({
                    "name": name, "vmaddr": vmaddr, "vmsize": vmsize,
                    "fileoff": fileoff, "filesize": filesize,
                })
            elif cmd == 0x2:  # LC_SYMTAB
                self.symtab = struct.unpack_from("<IIII", self.data, off + 8)
            off += cmdsize

    @property
    def base(self) -> int:
        for seg in self.segments:
            if seg["name"] == "__TEXT":
                return int(seg["vmaddr"])
        return int(self.segments[0]["vmaddr"]) if self.segments else 0

    def symbols(self) -> Dict[str, int]:
        """只解 LC_SYMTAB 里现成的符号；release 内核的 kallsyms 不在这里。"""
        out: Dict[str, int] = {}
        if not self.symtab:
            return out
        symoff, nsyms, stroff, strsize = self.symtab
        strtab = self.data[stroff:stroff + strsize]
        for i in range(nsyms):
            base = symoff + i * 16
            n_strx, n_type, _sect, _desc, n_value = struct.unpack_from("<IBBHQ", self.data, base)
            if n_strx == 0 or n_strx >= len(strtab):
                continue
            end = strtab.find(b"\x00", n_strx)
            name = strtab[n_strx:end if end > 0 else None].decode("ascii", "replace")
            if name:
                out[name] = n_value
        return out


# ---------------------------------------------------------------------------
# 自检：合成一个最小 Mach-O（LC_SEGMENT_64 + LC_SYMTAB），走完整解析
# ---------------------------------------------------------------------------


def selftest() -> int:
    text_off = 32 + 72 + 24  # header + LC_SEGMENT_64(72) + LC_SYMTAB(24)
    strtab = b"\x00_main\x00_kernel_base\x00"
    sym1 = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0xFFFFFFF007004000)
    sym2 = struct.pack("<IBBHQ", 7, 0x0F, 1, 0, 0xFFFFFFF007008000)
    symtab = sym1 + sym2
    body_off = text_off
    symoff = body_off + 16
    stroff = symoff + len(symtab)
    total = stroff + len(strtab)

    hdr = struct.pack("<IiiIIIII", MACHO_MAGIC_64, 0x0100000C, 0, 2, 2, 72 + 24, 0, 0)
    seg = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT\x00", 0xFFFFFFF007004000, 0x4000,
                      body_off, 16, 7, 5, 1, 0)
    sym = struct.pack("<IIIIII", 0x2, 24, symoff, 2, stroff, len(strtab))
    data = hdr + seg + sym + b"\xAA" * 16 + symtab + strtab
    assert len(data) == total, (len(data), total)

    m = MachO(data)
    assert m.base == 0xFFFFFFF007004000, hex(m.base)
    syms = m.symbols()
    assert syms.get("_main") == 0xFFFFFFF007004000, syms
    assert syms.get("_kernel_base") == 0xFFFFFFF007008000, syms
    assert m.segments[0]["name"] == "__TEXT"

    # IM4P 往返：magic + 类型长度 + 类型 + 载荷长度 + 载荷
    typ, body = b"krnl", b"\x00" * 8
    im4p = b"IM4P" + bytes([len(typ)]) + typ + bytes([len(body)]) + body
    t, p = unwrap_im4p(im4p)
    assert t == "krnl" and p == body, (t, p)

    print("selftest ok: Mach-O base=0x%x, %d symbols, segments=%d, IM4P=%s"
          % (m.base, len(syms), len(m.segments), t))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def cmd_unwrap(args) -> int:
    blob = Path(args.path).read_bytes()
    try:
        typ, payload = unwrap_im4p(blob)
    except ValueError as exc:
        print("! %s" % exc, file=sys.stderr)
        return 1
    print("IM4P 类型: %s, 载荷 %.1f MiB" % (typ, len(payload) / (1 << 20)))
    data = decompress(payload)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    m = MachO(data)
    print("→ %s  (%.1f MiB, base=0x%x, %d 段)"
          % (out, len(data) / (1 << 20), m.base, len(m.segments)))
    return 0


def cmd_info(args) -> int:
    data = Path(args.path).read_bytes()
    if data[:4] == b"IM4P":
        typ, payload = unwrap_im4p(data)
        print("这是 IM4P（%s），先跑 unwrap 解到裸 kernelcache" % typ)
        data = decompress(payload)
    m = MachO(data)
    print("cputype=0x%x filetype=%d base=0x%x" % (m.cputype, m.filetype, m.base))
    for seg in m.segments:
        print("  %-16s vm=0x%016x size=0x%-8x file=0x%08x"
              % (seg["name"], seg["vmaddr"], seg["vmsize"], seg["fileoff"]))
    print("符号表: %s" % ("有 %d 条" % len(m.symbols()) if m.symtab else "无（release 内核走 kallsyms，用 kallsyms 扫描或 ipsw 工具）"))
    return 0


def cmd_symbols(args) -> int:
    data = Path(args.path).read_bytes()
    if data[:4] == b"IM4P":
        data = decompress(unwrap_im4p(data)[1])
    m = MachO(data)
    syms = m.symbols()
    if not syms:
        print("这个 kernelcache 没有 LC_SYMTAB（正常，release 内核把符号放在 kallsyms 里）。")
        print("两条路：")
        print("  1) blacktop/ipsw: ipsw kernel symaddr <kernelcache> --all")
        print("  2) jtool2: jtool2 --analyze <kernelcache>")
        return 2
    pats = [p.strip() for p in (args.grep or "").split(",") if p.strip()]
    shown = 0
    for name in sorted(syms):
        if pats and not any(p in name for p in pats):
            continue
        print("0x%016x  %s" % (syms[name], name))
        shown += 1
    print("--- %d/%d 条" % (shown, len(syms)))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="kernel.py", description="kernelcache 解封装 / 解析 / 提符号")
    sub = ap.add_subparsers(dest="cmd")

    u = sub.add_parser("unwrap", help="IM4P → 裸 kernelcache")
    u.add_argument("path")
    u.add_argument("-o", "--out", default="out/kernelcache.bin")
    u.set_defaults(func=cmd_unwrap)

    i = sub.add_parser("info", help="打印段表与符号表概况")
    i.add_argument("path")
    i.set_defaults(func=cmd_info)

    s = sub.add_parser("symbols", help="提符号（可 grep）")
    s.add_argument("path")
    s.add_argument("--grep")
    s.set_defaults(func=cmd_symbols)

    st = sub.add_parser("selftest", help="用合成 Mach-O 验证解析器")
    st.set_defaults(func=lambda a: selftest())

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
