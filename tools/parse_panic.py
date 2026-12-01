#!/usr/bin/env python3
"""读 panic 日志 → 判断 stage1 是否打中 → 给 stage2 的 A/B 对比依据。

设备上 panic 日志在：设置 → 隐私与安全性 → 分析与改进 → 分析数据 → panic-full-*
格式有两种：JSON（bug_type 210，字段里有 panicString）和纯文本。两种都吃。

用法：
  python parse_panic.py panic-full-2026-12-01.txt
  python parse_panic.py panic-a.txt --json out/a.json
  python parse_panic.py --compare out/a.json out/b.json     # 占位前后对比
  python parse_panic.py --selftest
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

RE_PANIC = re.compile(r"panic\(cpu\s+\d+\s+caller\s+(0x[0-9a-fA-F]+)\):\s*(.*)")
RE_GATE = re.compile(r"\[iokit\.IOCommandGate\]:\s*(element modified after free|.*)")
RE_OFF = re.compile(r"\(off:(\d+),\s*val:(0x[0-9a-fA-F]+),\s*sz:(\d+),\s*ptr:(0x[0-9a-fA-F]+)\)")
RE_KERNEL = re.compile(r"Darwin Kernel Version ([^;]+);\s*root:(xnu-\S+)")
RE_SOC = re.compile(r"RELEASE_ARM64_(\w+)")
RE_TASK = re.compile(r"Panicked task [^:]+:\s*pid (\d+):\s*(\S+)")
RE_KEXT_ID = re.compile(r"^\s+(com\.apple\.[\w.]+)\(([\d.]+)\)(?:\[([0-9A-F]+)\])?")
RE_KEXT_ADDR = re.compile(r"^\s+(?:@)?(0x[0-9a-fA-F]+)->(0x[0-9a-fA-F]+)")


def load_text(path: Path) -> str:
    raw = path.read_text(encoding="utf-8", errors="replace")
    # JSON 形式：把 panicString 抠出来，其余字段当附加信息
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return raw
        parts = []
        for key in ("panicString", "message", "description"):
            if isinstance(data.get(key), str):
                parts.append(data[key])
        for key in ("product", "build", "kernel", "bug_type"):
            if data.get(key):
                parts.append("%s: %s" % (key, data[key]))
        return "\n".join(parts) if parts else raw
    return raw


def parse(text: str) -> Dict[str, object]:
    out: Dict[str, object] = {
        "verdict": "MISS",
        "reason": "",
        "gate_msg": None,
        "off": None,
        "val": None,
        "sz": None,
        "ptr": None,
        "ptr_low": None,
        "kernel": None,
        "xnu": None,
        "soc": None,
        "panicked_pid": None,
        "panicked_task": None,
        "kexts": [],
        "jb26_in_log": "jb26" in text,
    }

    m = RE_KERNEL.search(text)
    if m:
        out["kernel"] = m.group(1).strip()
        out["xnu"] = m.group(2).strip()
    m = RE_SOC.search(text)
    if m:
        out["soc"] = m.group(1)
    m = RE_TASK.search(text)
    if m:
        out["panicked_pid"] = int(m.group(1))
        out["panicked_task"] = m.group(2)

    for line in text.splitlines():
        km = RE_KEXT_ID.match(line)
        if km:
            out["kexts"].append({"id": km.group(1), "ver": km.group(2), "base": None})
            continue
        am = RE_KEXT_ADDR.match(line)
        if am and out["kexts"] and out["kexts"][-1]["base"] is None:
            out["kexts"][-1]["base"] = am.group(1)

    m = RE_GATE.search(text)
    if m:
        out["gate_msg"] = m.group(1)
        mo = RE_OFF.search(text)
        if mo:
            out["off"] = int(mo.group(1))
            out["val"] = mo.group(2)
            out["sz"] = int(mo.group(3))
            out["ptr"] = mo.group(4)
            out["ptr_low"] = mo.group(4)[-3:].lower()
        out["verdict"] = "HIT"
        out["reason"] = "IOCommandGate 释放后被改写（CVE-2026-20637 命中）"
    else:
        pm = RE_PANIC.search(text)
        if pm:
            out["reason"] = "有 panic 但不是 IOCommandGate：%s" % pm.group(2)[:80]
            if any("AppleSEPKeyStore" in k["id"] for k in out["kexts"]):
                out["verdict"] = "NEAR"
                out["reason"] = "AppleSEPKeyStore 在 backtrace 里，但不是 gate 改写签名——可能窗口擦到了"
        else:
            out["reason"] = "没找到 panic 行（日志可能不是 panic-full，或被截断）"
    return out


def show(res: Dict[str, object]) -> None:
    v = str(res["verdict"])
    mark = {"HIT": "✔ 命中", "NEAR": "~ 擦到", "MISS": "✘ 未命中"}.get(v, v)
    print("判定      : %s" % mark)
    print("说明      : %s" % res["reason"])
    if res["kernel"]:
        print("内核      : %s (%s)" % (res["kernel"], res["xnu"]))
    if res["soc"]:
        print("SoC       : %s" % res["soc"])
    if res["panicked_pid"]:
        print("panic 进程: pid %s (%s)" % (res["panicked_pid"], res["panicked_task"]))
    if res["off"] is not None:
        print("gate 现场 : off=%s sz=%s ptr=%s (低 12 位 %s)"
              % (res["off"], res["sz"], res["ptr"], res["ptr_low"]))
    if res["kexts"]:
        print("backtrace :")
        for k in res["kexts"]:
            print("   %s %s @ %s" % (k["id"], k["ver"], k["base"]))
    print("jb26 痕迹 : %s" % ("有" if res["jb26_in_log"] else "没有（确认跑的是 jb26 这个包？）"))


def compare(a: Dict[str, object], b: Dict[str, object]) -> int:
    print("=== A/B 对比（占位前 vs 占位后）===")
    for label, res in (("A", a), ("B", b)):
        print("  %s: %s  off=%s sz=%s ptr_low=%s"
              % (label, res["verdict"], res["off"], res["sz"], res["ptr_low"]))
    a_hit, b_hit = a["verdict"] == "HIT", b["verdict"] == "HIT"
    if not (a_hit and b_hit):
        print()
        print("两边都必须命中才谈得上对比；先让 stage1 稳定复现。")
        return 1
    changed = []
    if a["off"] != b["off"]:
        changed.append("off 变了（%s → %s）" % (a["off"], b["off"]))
    if a["sz"] != b["sz"]:
        changed.append("sz 变了（%s → %s）" % (a["sz"], b["sz"]))
    if a["ptr_low"] != b["ptr_low"]:
        changed.append("ptr 低 12 位变了（%s → %s）" % (a["ptr_low"], b["ptr_low"]))
    print()
    if changed:
        print("结论：占位**可能生效**——%s" % "；".join(changed))
        print("下一步：把 stage2 的占位数量按 2 倍步进加压，观察 ptr 是否朝你的喷射地址段收敛。")
        return 0
    print("结论：现场特征完全一致 → 这次占位没打中同一个槽位。")
    print("下一步：换 size class（stage2_params.h 的 JB26_SIZE_CLASS）重试，或加大喷射数量。")
    return 2


def selftest() -> int:
    import tempfile

    sample = """panic(cpu 4 caller 0xfffffff015b84ae0): [iokit.IOCommandGate]: element modified after free
  (off:72, val:0xfffffffffffffe00, sz:80, ptr:0xffffffe69b7d0db0)
   72: 0xfffffffffffffe00

Kernel version: Darwin Kernel Version 25.1.0: Thu Oct 23 11:09:22 PDT 2025;
  root:xnu-12377.42.6~55/RELEASE_ARM64_T8130

Panicked task 0xffffffe5b4f1e820: pid 956: jb26

Kernel Extensions in backtrace:
   com.apple.driver.AppleSEPKeyStore(2.0)[AD3CDADB-06B6-32F5-9E47-9889901353CA]
      @0xfffffff016a47020->0xfffffff016a84f9f
"""
    sample_b = sample.replace("ptr:0xffffffe69b7d0db0", "ptr:0xffffffe69b7d1a80")
    miss = """panic(cpu 0 caller 0xfffffff007123456): Kernel data abort. at pc 0xfffffff007aabbcc
Kernel version: Darwin Kernel Version 25.1.0: Thu Oct 23 11:09:22 PDT 2025;
  root:xnu-12377.42.6~55/RELEASE_ARM64_T8130
"""

    tmp = Path(tempfile.mkdtemp(prefix="jb26-panic-"))
    try:
        pa, pb, pm = tmp / "a.txt", tmp / "b.txt", tmp / "m.txt"
        pa.write_text(sample, encoding="utf-8")
        pb.write_text(sample_b, encoding="utf-8")
        pm.write_text(miss, encoding="utf-8")

        ra, rb, rm = parse(load_text(pa)), parse(load_text(pb)), parse(load_text(pm))
        assert ra["verdict"] == "HIT", ra
        assert ra["off"] == 72 and ra["sz"] == 80, ra
        assert ra["soc"] == "T8130", ra
        assert ra["panicked_task"] == "jb26"
        assert any("AppleSEPKeyStore" in k["id"] for k in ra["kexts"]), ra["kexts"]
        assert rm["verdict"] == "MISS", rm

        rc = compare(ra, rb)
        assert rc == 0, rc

        print()
        print("selftest ok: HIT/MISS 判定正确, A/B 能看出 ptr 变化")
        return 0
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="panic 日志 → stage1 判定 / stage2 A-B 对比")
    ap.add_argument("path", nargs="?", help="panic-full-* 文件")
    ap.add_argument("--json", help="把解析结果写到这个文件")
    ap.add_argument("--compare", nargs=2, metavar=("A_JSON", "B_JSON"))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    if args.compare:
        a = json.loads(Path(args.compare[0]).read_text(encoding="utf-8"))
        b = json.loads(Path(args.compare[1]).read_text(encoding="utf-8"))
        return compare(a, b)

    if not args.path:
        ap.error("要么给 panic 文件，要么用 --compare / --selftest")

    res = parse(load_text(Path(args.path)))
    show(res)
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print()
        print("→ %s（留着做 A/B：下次占位后再解析一份，然后 --compare）" % args.json)

    return 0 if res["verdict"] in ("HIT", "NEAR") else 3


if __name__ == "__main__":
    raise SystemExit(main())
