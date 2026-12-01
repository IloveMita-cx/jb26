# 装不上 / 点开报"不完整"——按这条线查

## 一、症状对应关系

| 症状 | iOS 在做什么 | 需要哪个端点 |
|---|---|---|
| 登录提示「无法联系服务器」 | 走 Apple ID 认证 | `appleid.apple.com`、`gsa.apple.com` |
| 装上了但点开「无法验证其完整性」/「不完整」 | 启动前在线校验签名证书链 | `ocsp.apple.com`、`ppq.apple.com` |
| App Store 免费 App 能下 | 走的 CDN，被放行 | `iosapps.itunes.apple.com` 等 |

三条一对照就清楚了：**能下 App 但验不了签、也登不上 ID**，典型是"部分域名被劫持/拦截"，
而不是证书本身坏了。绕 ID 的描述文件（或改过的 DNS）经常正好把 ocsp/appleid 这类域名指到
黑洞，绕过流程能用，但苹果的验证链断了。

## 二、先证明它（手机 Safari 逐个打开，30 秒）

| URL | 期望 |
|---|---|
| `https://ocsp.apple.com/` | 返回一个 XML/纯文本，不是"无法连接" |
| `https://ppq.apple.com/` | 同上 |
| `https://appleid.apple.com/` | 出现苹果登录页 |
| `https://gsa.apple.com/` | 出现苹果登录页 |
| `https://captive.apple.com/hotspot-detect.html` | 显示 `Success` |

有一个打不开 → 就是这个域名被拦了，后面所有验证都会失败。

## 三、按顺序修（都不花钱）

1. **先看有没有描述文件在劫持**
   设置 → 通用 → VPN 与设备管理 → 看列表里有没有你不认识的配置描述文件。
   有就删掉，重启，再测第二节的 URL。
2. **换网络验证**
   蜂窝数据 vs Wi-Fi 各试一次；很多绕过只劫持 Wi-Fi 的 DNS。
   如果蜂窝下能登录 Apple ID，那就是 Wi-Fi 的 DNS 问题。
3. **把 DNS 改成 8.8.8.8 / 1.1.1.1**
   Wi-Fi → 点 ⓘ → 配置 DNS → 手动 → 删掉原来的 → 加 `8.8.8.8`。
   改完再测第二节。
4. **校准时间**
   设置 → 通用 → 日期与时间 → 自动设置 打开（证书校验对时间敏感，偏差大会直接失败）。
5. 以上都通之后，重新用 Sideloadly 签一次并**信任证书**：
   设置 → 通用 → VPN 与设备管理 → 「开发者 App」→ 你的 Apple ID → 信任。

## 四、如果端点始终不通

那这台机器就装不了任何签名 App（不是 jb26 的问题，任何 ipa 都一样）。剩下的只有：
把设备恢复到可正常激活的状态（需要原 Apple ID 或购买凭证），或者换一台设备做验证。

## 五、jb26 这边我已经做的加固

- `Info.plist` 补齐 `CFBundleSupportedPlatforms` / `DTPlatformName` / `DTSDKName` 等平台键
  （缺这些容易被判"bundle 不完整"）
- 侧载流程不用 `get-task-allow`（调试 entitlement 需要匹配的开发描述文件，免费证书下常配不上）
- 二进制是标准 arm64 Mach-O + ad-hoc 签名，Sideloadly 重签时会整包替换签名

## 六、判断"装上了但点开闪退"和"完整性报错"的区别

| 现象 | 含义 | 处理 |
|---|---|---|
| 点开弹窗「无法验证其完整性」 | 证书链没验过（本文档主题） | 走第二节/第三节 |
| 点开黑屏 2 秒后回到桌面 | 签名过了，但进程被 launch watchdog 杀了（我们的 App 本来就不带 UI） | 正常，看有没有 panic；没 panic 就加大 `AKS_ITERATIONS` |
| 图标灰色 / 转圈后消失 | 描述文件没装好 | 重签，确认 Sideloadly 日志里出现 "Installing profile" |
