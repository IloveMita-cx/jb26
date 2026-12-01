#!/usr/bin/env python3
"""把 .app 打成 .ipa，并在打包前做硬校验。

为什么需要校验：没有 Xcode 的机器（比如 Windows）只能拿到别人编好的二进制，
一个空壳或者 x86 的 dylib 打成 ipa 装上去只会闪退，白折腾一轮。
这里先验 Mach-O 魔数、架构、Info.plist 关键键，全部通过才肯打包。

用法：
  python make_ipa.py --app Payload/jb26.app -o jb26.ipa
  python make_ipa.py --app Payload/jb26.app --check-only
  python make_ipa.py --selftest
"""

from __future__ import annotations

import argparse
import hashlib
import plistlib
import shutil
import struct
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

CPU_ARM64 = 0x0100000C
SUBTYPE_ARM64E = 2

MAGIC_64_LE = b"\xcf\xfa\xed\xfe"
MAGIC_64_BE = b"\xfe\xed\xfa\xcf"
MAGIC_32_LE = b"\xce\xfa\xed\xfe"
MAGIC_32_BE = b"\xfe\xed\xfa\xce"
MAGIC_FAT_32 = b"\xca\xfe\xba\xbe"
MAGIC_FAT_64 = b"\xca\xfe\xba\xbf"


def macho_info(path: Path) -> Tuple[bool, str]:
    data = path.read_bytes()[:4096]
    if len(data) < 32:
        return False, "文件太小，不是 Mach-O"
    raw = data[:4]

    if raw in (MAGIC_FAT_32, MAGIC_FAT_64):
        return True, "fat 二进制（多架构）"
    if raw in (MAGIC_32_LE, MAGIC_32_BE):
        return False, "32 位 Mach-O（26.x 上跑不了）"
    if raw not in (MAGIC_64_LE, MAGIC_64_BE):
        return False, "魔数 %s 不是 Mach-O" % data[:4].hex()

    endian = "<" if raw == MAGIC_64_LE else ">"
    cputype, cpusubtype = struct.unpack_from(endian + "ii", data, 4)
    if cputype != CPU_ARM64:
        return False, "cputype=0x%x 不是 arm64" % cputype
    if cpusubtype == SUBTYPE_ARM64E:
        return True, "arm64e"
    return True, "arm64 (subtype=%d)" % cpusubtype


def validate_app(app: Path) -> Tuple[bool, List[str], List[str]]:
    ok: List[str] = []
    bad: List[str] = []
    if not app.is_dir():
        return False, ok, ["%s 不是目录" % app]
    ok.append("bundle 目录存在")

    plist_path = app / "Info.plist"
    if not plist_path.exists():
        bad.append("缺 Info.plist")
        return False, ok, bad
    try:
        with plist_path.open("rb") as fh:
            info = plistlib.load(fh)
    except Exception as exc:  # noqa: BLE001
        bad.append("Info.plist 解析失败: %s" % exc)
        return False, ok, bad
    ok.append("Info.plist 可解析")

    exe_name = info.get("CFBundleExecutable")
    if not exe_name:
        bad.append("Info.plist 缺 CFBundleExecutable")
        return False, ok, bad
    exe = app / exe_name
    if not exe.exists():
        bad.append("可执行文件不存在: %s" % exe_name)
        return False, ok, bad
    ok.append("可执行文件存在")

    good, why = macho_info(exe)
    (ok if good else bad).append("可执行文件: %s" % why)

    for key in ("CFBundleIdentifier", "MinimumOSVersion"):
        if not info.get(key):
            bad.append("Info.plist 缺 %s" % key)
    if info.get("CFBundleIdentifier"):
        ok.append("bundle id = %s" % info["CFBundleIdentifier"])

    if info.get("CFBundlePackageType") != "APPL":
        bad.append("CFBundlePackageType 不是 APPL（侧载会拒）")

    return not bad, ok, bad


def build_ipa(app: Path, out: Path) -> Path:
    if out.exists():
        out.unlink()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(app.rglob("*")):
            if path.is_dir():
                continue
            arc = Path("Payload") / app.name / path.relative_to(app)
            zf.write(path, arc.as_posix())
    return out


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def selftest() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="jb26-ipa-"))
    try:
        app = tmp / "Payload" / "jb26.app"
        app.mkdir(parents=True)
        info = {
            "CFBundleIdentifier": "com.jb26.chain",
            "CFBundleExecutable": "jb26",
            "CFBundlePackageType": "APPL",
            "MinimumOSVersion": "17.0",
        }
        (app / "Info.plist").write_bytes(plistlib.dumps(info))
        # 伪造一个 arm64e Mach-O 头
        hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, CPU_ARM64, SUBTYPE_ARM64E, 2, 0, 0, 0x200000, 0)
        (app / "jb26").write_bytes(hdr + b"\x00" * 128)

        good, ok, bad = validate_app(app)
        assert good, bad
        good_arch = any("arm64e" in x for x in ok)
        assert good_arch, ok

        ipa = build_ipa(app, tmp / "jb26.ipa")
        assert ipa.exists() and ipa.stat().st_size > 0
        with zipfile.ZipFile(ipa) as zf:
            names = zf.namelist()
        assert "Payload/jb26.app/Info.plist" in names, names
        assert "Payload/jb26.app/jb26" in names, names

        # 负例：把魔数改坏，必须被拦
        (app / "jb26").write_bytes(b"\x00" * 64)
        good2, _, bad2 = validate_app(app)
        assert not good2 and any("Mach-O" in x or "太小" in x for x in bad2), bad2

        print("selftest ok: 打包 %d 个成员, sha256=%s…, 坏二进制被拦" % (len(names), sha256_of(ipa)[:12]))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=".app → .ipa（带 Mach-O 校验）")
    ap.add_argument("--app", help="Payload/jb26.app 路径")
    ap.add_argument("-o", "--out", default="jb26.ipa")
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.app:
        ap.error("需要 --app")

    app = Path(args.app)
    good, ok, bad = validate_app(app)
    for line in ok:
        print("  ✔ %s" % line)
    for line in bad:
        print("  ✘ %s" % line)
    if not good:
        print()
        print("校验没过，不打包。先在 macOS 上 `make app` 生成合法 bundle。")
        return 2
    if args.check_only:
        print("校验通过")
        return 0

    out = build_ipa(app, Path(args.out))
    print()
    print("→ %s  (%.1f MB, sha256 %s…)" % (out, out.stat().st_size / (1 << 20), sha256_of(out)[:16]))
    print()
    print("侧载（Windows 也行）：")
    print("  1) 装 Sideloadly，登录你的 Apple ID（免费账号 7 天）")
    print("  2) IPA 拖进去，Start，等设备上出现 jb26")
    print("  3) 手机上先开 设置 → 通用 → VPN与设备管理 → 信任你的证书")
    print("  4) 打开 jb26：默认只跑 stage1，会 panic——这是预期，不是失败")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
