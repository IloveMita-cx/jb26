# 从这里开始（3 步，不需要任何密钥）

## 1. 上传

GitHub 网页 → New repository → 名字随便（比如 `jb26`）→ **Public**（macOS runner 免费）
→ 创建后点 "uploading an existing file" → 把本压缩包里的 `jb26/` **里面的内容**全拖进去
（要包括 `.github/` 和 `.gitignore`，拖完 Commit）。

> 上传时如果网页不显示 `.github` 文件夹，用 `Add file → Create new file`，
> 文件名直接敲 `.github/workflows/build-ipa.yml`，把本地这个文件的内容贴进去即可。

## 2. 点一下

仓库 → **Actions** → 左边选 `build-ipa` → 右边 **Run workflow** → 绿色按钮。

等 2~3 分钟，跑完点进那次运行，页面底部 **Artifacts** → 下载 `jb26-ipa`。

## 3. 装到手机

1. 解压得到 `jb26.ipa`
2. Windows 上装 [Sideloadly](https://sideloadly.io/)，登录你的 Apple ID（免费，7 天有效期）
3. IPA 拖进去 → Start
4. 手机：设置 → 通用 → VPN与设备管理 → 信任你的证书

## 装上去会发生什么

**打开 jb26 → 跑 AppleKeyStore 竞态 → 设备 panic 重启。**

这是**成功**，不是失败：说明 CVE-2026-20637 的窗口被你打中了。stage2~4（占位、泄漏、
读写）目前还是骨架，所以这个包**不会给你越狱**，它只证明"这条路是通的、你的机器能吃这一击"。

## 然后

1. 备份一次（iCloud 或电脑），再继续折腾
2. 抓 panic 日志：设置 → 隐私与安全性 → 分析与改进 → 分析数据 → `panic-full-*` 最新那条
3. 把日志放进 `jb26/out/`，跑一句：

```bash
python tools/parse_panic.py out/panic-full-xxxx.txt --json out/panic-a.json
```

它会告诉你：是不是真命中（`✔ 命中` / `~ 擦到` / `✘ 未命中`）、gate 现场的
`off/sz/ptr`、SoC 型号、backtrace 里有没有 `AppleSEPKeyStore`。

4. 把那个 `panic-a.json` 发我（比发整份日志省事），我按实测 `ptr` 特征改
   `chain/kread.c` 的 `uaf_groom()`

占位改完之后再抓一份 `panic-b.json`，本地就能对比：

```bash
python tools/parse_panic.py --compare out/panic-a.json out/panic-b.json
```

`ptr` 低 12 位变了 = 占位打中同一个槽位，可以继续加压；没变 = 换 size class。

## 别忘了

- 26.1 停签了，**千万别刷机**——刷一次就只能上 iOS 27.x，这条路永久断掉
- 侧载证书 7 天到期，重签就行，跟设备状态无关
- 只在自己的设备上跑
