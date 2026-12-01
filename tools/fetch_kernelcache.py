#!/usr/bin/env python3
"""取 26.1 的 kernelcache（只下需要的那一段，不拉整包 10 GB）。

用法：
  # 已经下过 IPSW 的话最省事
  python fetch_kernelcache.py --ipsw-file D:/ios/iPhone16,1_26.1.ipsw

  # 有直链
  python fetch_kernelcache.py --url https://example.com/iPhone16,1_26.1.ipsw

  # 只列成员名
  python fetch_kernelcache.py --url ... --list

拿到的 kernelcache 交给 kernel.py 解封装：
  python kernel.py unwrap out/kernelcache.raw -o out/kernelcache.bin
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ipsw as ipsw_mod

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "out" / "kernelcache.raw"

# 这些接口在 2026-12 实测返回 404，留着是为了"顺手能试"，失败就走 --url / --ipsw-file
RESOLVE_ENDPOINTS = [
    "https://api.ipsw.me/v4/device/{dev}?type=ipsw",
    "https://api.appledb.dev/ios/{dev}.json",
]


def try_resolve(device: str, version: str) -> str:
    import json
    import urllib.request

    for tpl in RESOLVE_ENDPOINTS:
        url = tpl.format(dev=device)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "jb26/0.1"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001
            print("  · %s → %s" % (url, exc.__class__.__name__))
            continue
        # 不同 API 结构不一样，只做最常见的两种尝试
        firmwares = data.get("firmwares") or data.get("versions") or []
        for fw in firmwares:
            if str(fw.get("version")) == version and fw.get("url"):
                return fw["url"]
    return ""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="取 26.1 kernelcache")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="IPSW 直链")
    src.add_argument("--ipsw-file", help="本地 IPSW 路径")
    ap.add_argument("--device", default="iPhone16,1")
    ap.add_argument("--version", default="26.1", help="配合自动解析用（多数 API 已失效，建议直接给 --url）")
    ap.add_argument("--list", action="store_true", help="只列成员名")
    ap.add_argument("--member", default="kernelcache.release", help="成员名匹配串")
    ap.add_argument("-o", "--out", default=str(DEFAULT_OUT))
    args = ap.parse_args(argv)

    target = args.ipsw_file
    if not target:
        target = args.url
        if not args.url:
            target = try_resolve(args.device, args.version)
            if not target:
                print("自动解析失败：手头这个版本的 IPSW 直链拿不到。")
                print("自己从 ipsw.me 页面或开发者门户拿到 .ipsw 链接，再喂 --url。")
                return 1

    print("源: %s" % target)
    s = ipsw_mod.IpswSource(target)
    entries = s.entries()
    print("成员 %d 个" % len(entries))

    if args.list:
        for e in entries:
            print("  %-52s %8.1f MiB  method=%d" % (e.name, e.uncomp_size / (1 << 20), e.method))
        return 0

    entry = s.find(args.member)
    if entry is None:
        print("没找到匹配 %r 的成员；用 --list 看看实际名字" % args.member)
        return 1

    print("命中: %s (%.1f MiB)" % (entry.name, entry.uncomp_size / (1 << 20)))
    out = s.extract(entry, Path(args.out))
    print("→ %s (%.1f MiB)" % (out, out.stat().st_size / (1 << 20)))
    print("下一步: python kernel.py unwrap %s -o out/kernelcache.bin" % out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
