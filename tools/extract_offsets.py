#!/usr/bin/env python3
"""把符号来源合成 chain/offsets.json，并做范围校验。

为什么不是"全自动解析 kallsyms"：release 内核把符号放在 kallsyms 里，
靠启发式硬解容易错一个符号就整链 panic。这里改成"吃成熟工具的输出"，
校验每个地址都落在 kernel 的 vm 区间内，缺什么就明确告诉你缺什么。

支持的输入格式（自动识别）：
  1) ipsw kernel symaddr 的输出:   0xfffffff007a1b2c0  kernproc
  2) jtool2 --analyze / nm 风格:     fffffff007a1b2c0 T _kernproc
  3) 手写 CSV:                       kernproc,0xfffffff007a1b2c0

用法：
  python extract_offsets.py --kernelcache out/kernelcache.bin --symbols syms.txt
  python extract_offsets.py --symbols syms.txt --anchors
  python extract_offsets.py --selftest
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kernel as kernel_mod  # noqa: E402

DEFAULT_OUT = HERE.parent / "chain" / "offsets.json"

# offsets.json 里需要哪些键，以及它们的来源分类
#   symbol   来自符号表（能自动填）
#   struct   结构体偏移，必须靠反汇编，脚本只能提示
FIELD_KINDS = {
    "kernel_base": "symbol",
    "kernproc": "symbol",
    "allproc": "symbol",
    "amfi_ops": "symbol",
    "trustcache_ops": "symbol",
    "pmap_ops": "symbol",
    "kernel_slide": "runtime",
    "off_task_bsd_info": "struct",
    "off_proc_p_uid": "struct",
    "off_proc_p_csflags": "struct",
    "off_ucred_cr_uid": "struct",
}

# 符号名候选：不同内核版本/工具输出可能带下划线前缀
ALIASES = {
    "kernproc": ["kernproc", "_kernproc"],
    "allproc": ["allproc", "_allproc"],
    "amfi_ops": ["amfi_ops", "_amfi_ops", "amfi_ops_table"],
    "trustcache_ops": ["trustcache_ops", "_trustcache_ops", "trust_cache_ops"],
    "pmap_ops": ["pmap_ops", "_pmap_ops"],
    "kernel_base": ["kernel_base", "_kernel_base", "start", "_start"],
}

RE_IPSW = re.compile(r"^(0x[0-9a-fA-F]+)\s+[A-Za-z_]\w*?\s+(\S+)\s*$")
RE_IPSW2 = re.compile(r"^(0x[0-9a-fA-F]+)\s+(\S+)\s*$")
RE_NM = re.compile(r"^([0-9a-fA-F]{8,16})\s+[A-Za-z]\s+(\S+)\s*$")
RE_CSV = re.compile(r"^([A-Za-z_][\w.]*)\s*,\s*(0x)?([0-9a-fA-F]+)\s*$")


def parse_symbols(text: str) -> Dict[str, int]:
    """把三种格式混在一起也能认。"""
    out: Dict[str, int] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "//")):
            continue
        m = RE_CSV.match(line)
        if m:  # 先认 CSV，避免被别的规则误吃
            out[m.group(1).lstrip("_")] = int(m.group(3), 16)
            continue
        m = RE_NM.match(line)
        if m:
            out[m.group(2).lstrip("_")] = int(m.group(1), 16)
            continue
        m = RE_IPSW.match(line)
        if m:
            out[m.group(2).lstrip("_")] = int(m.group(1), 16)
            continue
        m = RE_IPSW2.match(line)
        if m:
            out[m.group(2).lstrip("_")] = int(m.group(1), 16)
    # 同时保留带下划线原名，方便反查
    for k in list(out):
        out.setdefault("_" + k, out[k])
    return out


def resolve(syms: Dict[str, int]) -> Dict[str, int]:
    filled: Dict[str, int] = {}
    for field, cands in ALIASES.items():
        for c in cands:
            if c in syms:
                filled[field] = syms[c]
                break
        else:
            for c in cands:
                key = c.lstrip("_")
                if key in syms:
                    filled[field] = syms[key]
                    break
    return filled


def kernel_range(macho: kernel_mod.MachO) -> Tuple[int, int]:
    """返回 (__TEXT vmaddr, __TEXT vmaddr + 最高 vmaddr 段末尾)。"""
    base = macho.base
    top = 0
    for seg in macho.segments:
        end = int(seg["vmaddr"]) + int(seg["vmsize"])
        top = max(top, end)
    return base, top


def validate(values: Dict[str, int], base: int, top: int) -> List[str]:
    problems = []
    for k, v in values.items():
        if k in ("kernel_base", "kernel_slide"):
            continue
        if v == 0:
            problems.append("%s 是 0" % k)
            continue
        if not (base <= v < top):
            problems.append("%s=0x%x 不在 kernel 区间 [0x%x, 0x%x) 内" % (k, v, base, top))
        if v % 8 != 0:
            problems.append("%s=0x%x 未按 8 字节对齐（可疑）" % (k, v))
    return problems


def build(args) -> int:
    syms: Dict[str, int] = {}
    base = top = 0

    if args.symbols:
        syms.update(parse_symbols(Path(args.symbols).read_text(encoding="utf-8", errors="replace")))
        print("符号来源 %s：解析到 %d 条" % (args.symbols, len(syms)))

    if args.kernelcache:
        data = Path(args.kernelcache).read_bytes()
        if data[:4] == b"IM4P":
            data = kernel_mod.decompress(kernel_mod.unwrap_im4p(data)[1])
        macho = kernel_mod.MachO(data)
        base, top = kernel_range(macho)
        print("kernel: base=0x%x top=0x%x 段数=%d" % (base, top, len(macho.segments)))
        if not syms:
            tab = macho.symbols()
            if tab:
                syms.update({k.lstrip("_"): v for k, v in tab.items()})
                print("kernelcache 自带 LC_SYMTAB：%d 条" % len(tab))
            else:
                print("kernelcache 没有 LC_SYMTAB（release 内核正常），需要 --symbols")

    filled = resolve(syms)
    if base:
        filled["kernel_base"] = base

    template = {
        "_note": "由 tools/extract_offsets.py 生成；struct 偏移需反汇编确认",
        "_filled_from": ",".join(x for x in [args.symbols, args.kernelcache] if x),
        "_base": hex(base) if base else "unknown",
        "kernel_base": filled.get("kernel_base", 0),
        "kernel_slide": 0,
        "kernproc": filled.get("kernproc", 0),
        "allproc": filled.get("allproc", 0),
        "amfi_ops": filled.get("amfi_ops", 0),
        "trustcache_ops": filled.get("trustcache_ops", 0),
        "pmap_ops": filled.get("pmap_ops", 0),
        "off_task_bsd_info": 0,
        "off_proc_p_uid": 0,
        "off_proc_p_csflags": 0,
        "off_ucred_cr_uid": 0,
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(template, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print()
    print("写入 %s" % out)
    missing = []
    for k, v in template.items():
        if k.startswith("_"):
            continue
        kind = FIELD_KINDS.get(k, "?")
        shown = hex(v) if isinstance(v, int) and v else str(v)
        print("  %-22s %-8s %s" % (k, kind, shown))
        if not v and kind != "runtime":
            missing.append(k)

    problems = validate(filled, base, top) if base and top else []

    print()
    if problems:
        print("校验问题：")
        for p in problems:
            print("  ! %s" % p)
    if missing:
        print("还缺：%s" % ", ".join(missing))
        struct_missing = [m for m in missing if FIELD_KINDS.get(m) == "struct"]
        if struct_missing:
            print()
            print("结构体偏移没法从符号表拿，要反汇编：")
            print("  · off_task_bsd_info   : 找 task_bsd_info 的取用点（task->bsd_info 偏移）")
            print("  · off_proc_p_uid      : proc 结构里 p_uid/p_ucred 的相对位置")
            print("  · off_proc_p_csflags  : 同上，codedirectory 里的 cs_flags")
            print("  · off_ucred_cr_uid    : ucred 开头 4 个 id 字段（uid/ruid/svuid/gid）")
            print("  工具：ida / hopper / radare2 打开 out/kernelcache.bin，按符号定位结构体访问")
    if args.anchors:
        if any(not template.get(f) for f in ("kernel_base", "kernproc", "allproc")):
            print("anchors 检查未通过：kernel_base / kernproc / allproc 缺一不可")
            return 3
        print("anchors 检查通过")
    return 0


# ---------------------------------------------------------------------------
# 自检：合成三份符号文件，验证解析 + 校验 + 越界检测
# ---------------------------------------------------------------------------


def selftest() -> int:
    import tempfile

    base = 0xFFFFFFF007004000
    top = base + 0x2000000
    sample = "\n".join([
        "# ipsw kernel symaddr 输出",
        "0x%x  kernproc" % (base + 0x1000),
        "0x%x  allproc" % (base + 0x2000),
        "0x%x  amfi_ops" % (base + 0x3008),
        "# nm 风格",
        "%016x T _pmap_ops" % (base + 0x4000),
        "# CSV",
        "trustcache_ops,0x%x" % (base + 0x5000),
        "0x%x  bogus_symbol" % (base + 0x9000000),   # 故意越界，不该进模板
    ]) + "\n"

    tmp = Path(tempfile.mkdtemp(prefix="jb26-off-"))
    try:
        sp = tmp / "syms.txt"
        sp.write_text(sample, encoding="utf-8")
        parsed = parse_symbols(sample)
        assert parsed.get("kernproc") == base + 0x1000, parsed.get("kernproc")
        assert parsed.get("_pmap_ops") == base + 0x4000
        assert parsed.get("trustcache_ops") == base + 0x5000

        resolved = resolve(parsed)
        assert resolved["kernproc"] == base + 0x1000
        assert resolved["pmap_ops"] == base + 0x4000
        assert resolved["trustcache_ops"] == base + 0x5000

        problems = validate(resolved, base, top)
        assert not problems, problems

        # 越界检测：把 bogus 塞进去应当被抓
        bad = dict(resolved)
        bad["kernproc"] = base + 0x9000000
        assert validate(bad, base, top), "越界没被抓住"

        ot = tmp / "offsets.json"
        rc = build(argparse.Namespace(symbols=str(sp), kernelcache=None, out=str(ot), anchors=False))
        assert rc == 0
        data = json.loads(ot.read_text(encoding="utf-8"))
        assert data["kernproc"] == base + 0x1000
        assert data["kernel_base"] == 0  # 没给 kernelcache，base 留空
        print("selftest ok: 解析 5 个符号, 越界能抓, offsets.json 已写出")
        return 0
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="符号 → chain/offsets.json")
    ap.add_argument("--symbols", help="符号文件（ipsw / nm / CSV 混排都行）")
    ap.add_argument("--kernelcache", help="裸 kernelcache，用来取 base 和做范围校验")
    ap.add_argument("-o", "--out", default=str(DEFAULT_OUT))
    ap.add_argument("--anchors", action="store_true", help="缺关键符号时返回非 0")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.symbols and not args.kernelcache:
        ap.error("至少要给 --symbols 或 --kernelcache")
    return build(args)


if __name__ == "__main__":
    raise SystemExit(main())
