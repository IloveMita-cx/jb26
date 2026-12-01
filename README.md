# jb26 —— 给 iPhone 15 Pro / iOS 26.1 自建越狱链

> 目标机：`iPhone16,1`（iPhone 15 Pro）/ A17 Pro `t8130` / iOS 26.1
> 现实：**没有成品越狱可用**。本仓库是"从原语到越狱"的工程骨架，不是下载即用的一键工具。

## 为什么是自建

26.1 上三条成品路全断（详见 `notes/primitives.md`）：

- checkm8 只到 A11，A17 没有硬件洞
- Dopamine 在 A14~A17 上封顶 17.3.1，26.x 只给 A12/A13
- lara 明确写 26.1+ 不支持，且 26.0.x 早已停签、回不去

但 **26.1 上有一个公开的内核 UAF 还活着**：CVE-2026-20637（AppleKeyStore
`IOCommandGate` 竞态），26.1~26.2 有效、26.3 已修、App 沙盒内即可触达。
把它从"能 panic"推到"能读写"，就是一条属于 26.1 的链。

## 目录

```
tools/
  ipsw.py               IPSW 里按 Range 只取 kernelcache（不拉 10 GB）
  fetch_kernelcache.py  CLI：--url / --ipsw-file / --list
  kernel.py             IM4P 解封装 → LZSS 解压 → Mach-O 解析 → 提符号
  extract_offsets.py    符号 → chain/offsets.json（带区间校验 + anchors 检查）
  analyze_probe.py      zone_probe 的 JSONL → stage2 参数（可生成 C 头）
  make_ipa.py           .app → .ipa（打包前硬校验 Mach-O / Info.plist）
  parse_panic.py        panic 日志 → 命中判定 + stage2 的 A/B 对比
chain/
  exploit.h             接口与状态机
  aks.c                 stage1：CVE-2026-20637 竞态（可编译、会 panic）
  zone_probe.c          stage2 前置：port 占用 / size class / 竞态窗口测量（只读，不 panic）
  kread.c               stage2~4：UAF → 任意读写（骨架 + 逐条 TODO）
  patch.c               stage5：ucred / AMFI / trustcache / /var/jb
  main.m                执行入口（默认只跑 stage1）
  offsets.json          偏移表，由 extract_offsets.py 填
  stage2_params.h       analyze_probe.py 生成，kread.c 自动 include
  Makefile / Info.plist / entitlements.plist
jb/
  jbinit.sh             bootstrap 铺设：Procursus + Sileo + ElleKit + sshd
  com.jb26.jbinit.plist 自启
notes/
  primitives.md         26.1 原语清单、缺口、以及两个假项目
```

## 四个阶段（附验收标准）

| 阶段 | 做什么 | 验收 |
|---|---|---|
| 0. 取证 | 取 26.1 kernelcache，拿到 `kernel_base` 和关键符号 | `kernel.py info` 打出段表，`kernel_base` 与 Mach-O `__TEXT` vmaddr 一致 |
| 1. 打中 | 跑 `aks_race_run()` | 设备 panic，日志是 `[iokit.IOCommandGate]: element modified after free` |
| 1.5 测量 | 跑 `jb26probe`，量 port 占用 / size class / 窗口 | 拿到 `stage2_params.json`，`candidate_size_class` 不是 null |
| 2. 成型 | 占位 + 泄漏 + 读写 | `kread64(kernel_base)` 读出 Mach-O 头；不再 panic |
| 3. 落地 | ucred 提权 + AMFI/trustcache + `/var/jb` | `id -u` 为 0，`jbinit.sh --status` 全绿 |

阶段 0 现在就能做，阶段 1 一跑就 panic（预期），阶段 2 是真正的硬活。

## 阶段 0：取 kernelcache

```bash
# 有 IPSW 就直接用本地文件（最快）
python tools/fetch_kernelcache.py --ipsw-file D:/ios/iPhone16,1_26.1.ipsw --list
python tools/fetch_kernelcache.py --ipsw-file D:/ios/iPhone16,1_26.1.ipsw

# 只有直链也行（走 HTTP Range，只下 kernelcache 那一段）
python tools/fetch_kernelcache.py --url https://.../iPhone16,1_26.1.ipsw

python tools/kernel.py unwrap out/kernelcache.raw -o out/kernelcache.bin
python tools/kernel.py info out/kernelcache.bin
```

`kernel.py symbols` 在 release 内核上大概率报"没有 LC_SYMTAB"——这是正常现象，
release 内核把符号放在 kallsyms 里。补这一步用：

```bash
ipsw kernel symaddr out/kernelcache.bin --all | grep -E 'kernproc|allproc|amfi|trustcache'
# 或 jtool2 --analyze out/kernelcache.bin
```

把结果填进 `chain/offsets.json`（全是 10 进制或 0x 前缀都行）。

也可以让脚本代劳——它认 `ipsw` / `nm` / CSV 三种格式，并做区间与对齐校验：

```bash
ipsw kernel symaddr out/kernelcache.bin --all > out/syms.txt
python tools/extract_offsets.py --kernelcache out/kernelcache.bin --symbols out/syms.txt --anchors
```

缺 `kernproc` / `allproc` 时脚本会返回非 0（`--anchors`），并列出结构体偏移该怎么反汇编找。

自检（不需要内核文件）：

```bash
python tools/ipsw.py                    # 合成 zip 验证 Range/中央目录逻辑
python tools/kernel.py selftest         # 合成 Mach-O 验证解析器
python tools/extract_offsets.py --selftest   # 合成符号文件验证解析/校验/越界检测
```

## 阶段 1：确认竞态

```bash
cd chain && make
# 侧载 Payload/jb26.app（见下），点开后默认只跑 stage1
```

跑完看 `/var/mobile/Documents/jb26.log`，再抓 panic 日志（设置 → 隐私 → 分析与改进 →
分析数据 → `panic-full-*`）。日志里的 `off:72` 和 `AppleSEPKeyStore` 出现在 backtrace，
就说明窗口打中了。

### 阶段 1.5：量出 stage2 的起点

打中之后别急着写占位，先量三件事（**只读探测，不会 panic**）：

```bash
# 设备上：一行一个 JSON
./jb26probe --iters 2000 > /var/mobile/Documents/zone.jsonl
# 拿回来分析
python tools/analyze_probe.py zone.jsonl --emit-header
```

它回答：
- 一次 AppleKeyStore 连接在内核里 create 几个 port（`ports_per_connection`）
- 用户态能把哪些 kalloc size class 打满（`candidate_size_class`）
- 竞态窗口对线程配比多敏感（`us_per_iter`、最优 callers/closers）

输出两份东西：`out/stage2_params.json` 和 `chain/stage2_params.h`（`kread.c` 自动 include，
不用手抄）。这只是**起点值**：下一步用 A/B 法确认——占位前后各触发一次，
比较 panic 里 `off:72` 的指针特征，变了才算占位打对。

## 怎么拿到 ipa

先说清楚这个 ipa 是什么：**它是 stage1 的执行器**——装上去点开，会跑竞态然后 panic。
它不是越狱成品（stage2~4 还是骨架），别指望装上就能装 Sileo。

### 路 0：一条命令全自动（有 token 的话）

```bash
python tools/github_build.py --token ghp_xxx
```

它会：验证 token → 建仓库（默认 public，Actions 免费）→ `git push` → 触发
`build-ipa` → 轮询到结束 → 下载 artifact → 解出 `out/jb26.ipa` → 打印 sha256。
token 用完立刻从 `.git/config` 里抹掉。

PAT 最小权限（Fine-grained）：**Contents: RW、Actions: RW、Workflows: RW**，过期时间设最短。

```bash
python tools/github_build.py --dry-run        # 只打印计划，不联网
python tools/github_build.py --selftest       # 验证 artifact 解包逻辑
```

### 路 1：没有 Mac（手动版）

仓库自带 `.github/workflows/build-ipa.yml`，推上去点一下就有了：

```bash
git add jb26 && git commit -m "jb26 chain" && git push
# GitHub → Actions → build-ipa → Run workflow
# 跑完在 Artifacts 里下 jb26-ipa.zip，解压得到 jb26.ipa
```

产物是**未签名**的，正好给 Sideloadly 用你自己的 Apple ID 签。

### 路 2：有 Mac

```bash
cd chain && make app                 # 出 Payload/jb26.app
cd .. && python tools/make_ipa.py --app chain/Payload/jb26.app -o jb26.ipa
```

`make_ipa.py` 打包前会硬校验：`Info.plist` 关键键、可执行文件存在、
Mach-O 魔数、cputype 是 arm64/arm64e。空壳或者 x86 的二进制一律拦下，不会给你一个装上去闪退的包。

```bash
python tools/make_ipa.py --app chain/Payload/jb26.app --check-only   # 只校验
python tools/make_ipa.py --selftest                                 # 验证打包器本身
```

### 路 3：侧载

1. 装 Sideloadly（Windows 可用），登录 Apple ID（免费账号 7 天有效期）
2. 把 `jb26.ipa` 拖进去，Start
3. 手机上：设置 → 通用 → VPN与设备管理 → 信任你的证书
4. 打开 jb26 → 只跑 stage1 → panic → 抓 `panic-full-*` 日志

## 侧载限制（必须知道）

26.1 上没有 CoreTrust 绕过，所以 jb26.app 只能走正常签名：

- 免费 Apple ID：7 天到期，重签即可（越狱状态不受影响，但 app 会过期）
- 付费开发者账号：1 年
- **不要**去搜"永久签名""企业证书"，26.1 上没有，能装的都是别人的东西


## 构建现状（实测记录）

| 路线 | 结果 |
|---|---|
| GitHub **macOS** runner（免费账号） | ✘ 三次全部 completed/cancelled，runner 为空——免费计划拿不到 macOS runner |
| GitHub **ubuntu** runner + clang/ld64.lld 交叉编译 | ✔ 成功，产出 6.3 KB 的 jb26.ipa |

ubuntu 路线踩过的坑（都已修，写在这里省得再踩）：

1. 	heos/sdks 的 tarball 里有 iPhoneOS9.3 ~ 16.5，ind | head -1 会挑到 9.3 → 必须 sort -V | tail -1
2. iOS 上 kIOMasterPortDefault 不可用 → 用 MACH_PORT_NULL
3. patch.c 里重复声明 kread32 与 exploit.h 冲突 → 删掉 extern
4. ld64.lld 不支持 ObjC 的 __cfstring/__objc_const 重定位
   （INVALID relocation has width 8 bytes）→ 入口改成**纯 C**（chain/main.c），不要 UIKit

产物：out/jb26.ipa，Mach-O 64 位 arm64（不是 arm64e，ld64.lld 把 subtype 归零了；A17 上 arm64 一样跑）。

## 不刷机（先说清楚这件事）

越狱不是刷机。整条 jb26 流程里**没有任何一步会重装系统**：

| 步骤 | 动了什么 | 持久吗 | 怎么撤回 |
|---|---|---|---|
| 侧载 jb26.app | 装一个普通 App（Data 卷） | App 会过期 | 删 App |
| stage1 竞态 | 只在内核内存里竞态 | 否，panic 就重启 | 重启 |
| stage2~4 | 内核内存 | 否（重启即失效） | 重启 |
| stage5 提权 | 当前进程的 ucred | 否 | 重启 |
| `jbinit.sh` | 往 `/var/jb` 写文件、装包 | 是（只是文件） | `rm -rf /var/jb` |

系统卷（System Volume，sealed snapshot）全程没被写。开机链、SEP、iBoot、基带一概不碰。

**什么时候才会"刷"**：降级到别的 iOS 版本、或者设备进了恢复模式要重装。这两件事
在这里都做不了——26.1 已停签、A17 没有 blobs 也没有 checkm8，一刷就只能装最新的
iOS 27.x，26.1 永久丢失，CVE-2026-20637 那条路直接断掉。

所以结论是反的：**这台机器上唯一真正不可逆的操作就是刷机，别做。**

## 风险与恢复

| 现象 | 处理 |
|---|---|
| stage1 命中 panic | 正常现象；设备自动重启，数据一般无损（先备份） |
| 反复 panic 后起不来 | 硬重启；仍不行再考虑 DFU（最后手段，会丢 26.1） |
| bootstrap 装一半坏了 | `rm -rf /var/jb` 重来，不涉及系统 |
| App 证书过期 | 重签再装，越狱状态（如果有）不受影响 |

## 阶段 3 之后

```bash
# 设备上，root
scp jb/jbinit.sh jb/com.jb26.jbinit.plist root@<ip>:/var/jb/usr/local/
scp bootstrap.tar root@<ip>:/var/mobile/Documents/
ssh root@<ip> 'sh /var/jb/usr/local/jbinit.sh --tar /var/mobile/Documents/bootstrap.tar'
```

跑完 `jbinit.sh --status`：dpkg 在、ellekit 在、Sileo 在、sshd 起来，才算一台"越狱机"。
之后装插件走 Sileo，tweak 注入靠 ElleKit。

## 边界

- 这套东西只对**你自己的设备**用。链子和工具进了别人机器，性质就完全不同了。
- 阶段 1 会 panic，反复 panic 有概率损坏 APFS（尤其写到一半）。先在备份好的机器上试。
- 越狱后系统更新会抹掉一切，且 26.3 已修掉 CVE-2026-20637——升上去等于自断这条路。
