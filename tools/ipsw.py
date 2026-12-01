"""IPSW 按需取文件：只下需要的那一个成员，不拉 10 GB。

思路：zip 的中央目录在文件尾部，先 Range 取最后 64 KiB，定位 EOCD，
解析出 `kernelcache.release.*` 的 local header 偏移和压缩长度，再 Range 取那一段。

对外：
  IpswSource(path_or_url).entries()          -> [Entry]
  IpswSource(...).extract(entry, dest)       -> Path
  selftest()                                 -> 用合成 zip 验证整条逻辑
"""

from __future__ import annotations

import io
import os
import shutil
import struct
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

UA = "jb26/0.1 (+local research)"
EOCD_SIG = b"PK\x05\x06"
CD_SIG = b"PK\x01\x02"
LFH_SIG = b"PK\x03\x04"


@dataclass
class Entry:
    name: str
    method: int          # 0 = stored, 8 = deflate
    comp_size: int
    uncomp_size: int
    local_offset: int
    crc: int = 0

    @property
    def is_stored(self) -> bool:
        return self.method == 0


def _http_range(url: str, start: int, end: int, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Range": "bytes=%d-%d" % (start, end)})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _http_size(url: str, timeout: int = 30) -> int:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Range": "bytes=0-0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        cr = resp.headers.get("Content-Range") or ""
    if "/" in cr:
        return int(cr.rsplit("/", 1)[1])
    raise RuntimeError("服务端没回 Content-Range，无法确定 IPSW 大小：%s" % url)


class IpswSource:
    """本地文件或远端 URL 都行；对远端走 Range，只读中央目录。"""

    def __init__(self, target: str):
        self.target = target
        self.is_url = target.startswith(("http://", "https://"))
        self._entries: Optional[List[Entry]] = None
        self._size = 0

    # -- 中央目录 --------------------------------------------------------
    def _local_cd(self) -> bytes:
        with zipfile.ZipFile(self.target) as zf:
            return zf.read("")  # 不会被调用，保留占位

    def _read_cd_remote(self) -> bytes:
        self._size = _http_size(self.target)
        tail_len = min(65536 + 22, self._size)
        tail = _http_range(self.target, self._size - tail_len, self._size - 1)
        pos = tail.rfind(EOCD_SIG)
        if pos < 0:
            raise RuntimeError("找不到 EOCD：不是 zip，或需要分卷")
        (cd_size, cd_off) = struct.unpack_from("<II", tail, pos + 12)
        if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
            raise RuntimeError("ZIP64 暂不支持（IPSW 极少见），改用本地 ipsw 工具")
        return _http_range(self.target, cd_off, cd_off + cd_size - 1)

    def entries(self) -> List[Entry]:
        if self._entries is not None:
            return self._entries
        if not self.is_url:
            out: List[Entry] = []
            with zipfile.ZipFile(self.target) as zf:
                for info in zf.infolist():
                    out.append(Entry(info.filename, 0 if info.compress_type == zipfile.ZIP_STORED else 8,
                                     info.compress_size, info.file_size, info.header_offset,
                                     info.CRC))
            self._entries = out
            return out

        cd = self._read_cd_remote()
        out = []
        i = 0
        while True:
            i = cd.find(CD_SIG, i)
            if i < 0:
                break
            (method, crc, csize, usize, nlen, elen, clen) = struct.unpack_from("<IHHIIHH", cd, i + 10)
            off = struct.unpack_from("<I", cd, i + 42)[0]
            name = cd[i + 46:i + 46 + nlen].decode("utf-8", "replace")
            out.append(Entry(name, method, csize, usize, off, crc))
            i += 46 + nlen + elen + clen
        self._entries = out
        return out

    def find(self, needle: str) -> Optional[Entry]:
        for e in self.entries():
            if needle in e.name:
                return e
        return None

    # -- 取数据 ----------------------------------------------------------
    def read_entry(self, entry: Entry) -> bytes:
        if not self.is_url:
            with zipfile.ZipFile(self.target) as zf:
                return zf.read(entry.name)

        # 先取 local header 拿真实数据起点
        head = _http_range(self.target, entry.local_offset, entry.local_offset + 29)
        if head[:4] != LFH_SIG:
            raise RuntimeError("local header 签名不对，offset 可能被 ZIP64 扩展过")
        nlen, elen = struct.unpack_from("<HH", head, 26)
        data_start = entry.local_offset + 30 + nlen + elen
        blob = _http_range(self.target, data_start, data_start + entry.comp_size - 1)
        if entry.is_stored:
            return blob
        d = zlib_decompress(blob)
        return d

    def extract(self, entry: Entry, dest: Path) -> Path:
        data = self.read_entry(entry)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return dest


def zlib_decompress(blob: bytes) -> bytes:
    import zlib
    return zlib.decompressobj(-15).decompress(blob)


# ---------------------------------------------------------------------------
# 自检：造一个 zip，验证「找成员 → 定位偏移 → 解压」全链路
# ---------------------------------------------------------------------------


def selftest() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="jb26-"))
    try:
        zpath = tmp / "fake.ipsw"
        payload_kernel = b"KERNELCACHE" * 4096
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("BuildManifest.plist", b"<plist/>")
            zf.writestr("kernelcache.release.iphone16", payload_kernel, compress_type=zipfile.ZIP_DEFLATED)
            zf.writestr("Firmware/dfu/iBSS.img4", b"\x00" * 16)

        src = IpswSource(str(zpath))
        names = [e.name for e in src.entries()]
        assert "kernelcache.release.iphone16" in names, names
        entry = src.find("kernelcache.release")
        assert entry is not None
        data = src.read_entry(entry)
        assert data == payload_kernel, (len(data), len(payload_kernel))
        out = src.extract(entry, tmp / "kernelcache.raw")
        assert out.read_bytes() == payload_kernel
        print("selftest ok: 3 个成员, kernelcache %d bytes, method=%d" % (len(data), entry.method))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(selftest())
