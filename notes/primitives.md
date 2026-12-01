# 26.1 / A17 Pro 上还活着的原语（2026-12-01 快照）

先把结论摆清楚：**没有成品越狱。** 但 26.1 不是一片空白——它上面有可用的底层原语，
把它们串成链就是一条自研越狱。下面是逐个原语的"能干什么 / 缺什么"。

## 1. CVE-2026-20637 —— AppleSEPKeyStore IOCommandGate UAF

| 项 | 值 |
|---|---|
| 组件 | `com.apple.driver.AppleSEPKeyStore` |
| 影响 | iOS 26.1 ~ 26.2（实测） |
| 修复 | iOS 26.3 |
| 可达性 | 普通 App 沙盒内可达，不需要私有 entitlement |
| 触发 | 8 个线程 hammer `IOConnectCallMethod`(sel 0–15) + 4 个线程 race `IOServiceClose` |
| 公开代码 | <https://github.com/0xjohnnydev/CVE-2026-20637-AppleSEPKeyStore-UAF> |

**给你什么**：一个被释放的 `IOCommandGate`（OSObject，落 kalloc zone），
以及"释放后仍可被调用"的时间窗。

**缺什么**：没有 r/w。要补：
1. zone size class 判定（决定用什么对象占位）
2. 占位对象（`ipc_port` / IOSurface / pipe buffer，看 size 匹配）
3. slide 泄漏（从占位对象里可读回的 kernel 指针）
4. 读写原语（伪造对象布局，让内核把 stale 指针当合法 gate/port 用）

公开 PoC 目前只演示到 panic（`element modified after free`, off:72）。这既是"打中了"的证据，
也说明阶段 1 可用——后面几步没人公开做过 26.x 的。

## 2. MobileGestalt 沙盒逃逸（bl_sbx）

| 项 | 值 |
|---|---|
| 影响 | iOS 26.2 Beta 1 及以下（26.2b2 修） |
| 手段 | 操纵 `itunesstored` / `bookassetd` 两个高权限服务越权 |
| 给你什么 | 沙盒外文件访问、部分系统开关（侧载数量、灵动岛 UI、分屏） |
| 缺什么 | 没有 root、没有内核 r/w、不支持 TrollStore |

26.1 上**可用**，是链子的第一步（脱离沙盒后才有更多攻击面），但单靠它到不了越狱。

## 3. 不可用的几条路（省得你白试）

| 路 | 为什么不行 |
|---|---|
| checkm8 | A17 不在受影响列表（A5~A11） |
| Dopamine 3.0.13 | A14~A17 上限 17.3.1；26.x 只给 A12/A13 |
| lara / DarkSword | Support 表：26.0~26.0.1，**26.1+ 不支持** |
| TrollStore | 上限 17.0，26.1 没有 CoreTrust 绕过 |
| 降级到 26.0.x | 26.1 已停签（2025-12-19），26.0.x 更早停签，A17 无 blobs |

## 4. 两个"看起来像越狱"的坑

- **`D3CRYPTORDE/GuentherJB`（自称 sloof，iOS 26.1 内核利用）**：README 里
  `iPhone16,1` 被标成 "iPhone 16 Pro / A18 Pro"（实际是 iPhone 15 Pro / A17 Pro），
  同时写"仅支持 26.1"和"只在 26.2 可用"，还带 `.env` 里的 `SLOOF_CHAIN=0xdeadbeef`
  这种占位值。机型表都错的项目，不可能是能跑的链。
- **`kaysvip/ios-in`（"神也自卑 iOS"）**：自带 C2 控制台、加密载荷、窃密模块、
  公网部署脚本。这不是越狱工具，是攻击框架，别装。

## 5. 一句话路线图

```
App（侧载）
  → bl_sbx 脱沙盒                [现成]
  → CVE-2026-20637 UAF           [现成，命中即 panic]
  → 占位/泄漏/kread/kwrite        [自研，最难，2~6 个月量级]
  → 改 ucred + AMFI/trustcache    [自研，1~2 周]
  → /var/jb + bootstrap + ElleKit [现成脚本 jb/]
```
