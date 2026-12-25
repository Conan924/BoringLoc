<p align="center">
  <img src="Resources/iOS/AppIcons/AppIcon1024x1024.png" width="128" alt="BoringLoc icon">
</p>

<h1 align="center">BoringLoc</h1>
<p align="center"><strong>BoringSSL 网络定位复活版 · 让未修复的 iOS 重新接受 gs-loc 定位响应</strong></p>

> ⚠️ **仅用于你拥有或已获明确授权的设备与网络。** 虚拟定位可用于开发调试与授权测试；请勿用于考勤作弊、欺诈或任何违法用途。使用本项目的风险由你自行承担。

BoringLoc 是 [OpenHRTT/WLoc](https://github.com/OpenHRTT/wloc) 的 BoringSSL 复活版：保留 WLoc 的地图选点 / 收藏 / 高级锁定，把 PacketTunnel 内的本地 HTTPS 代理改为 **CVE-2026-114015 畸形叶证书链**（TLS 1.2），继续改写 `gs-loc.apple.com` / `gs-loc-cn.apple.com` 的网络定位响应。

**不需要安装根证书，不需要 DNS 描述文件，不需要 Wi‑Fi 手动代理。** 安装 App 并从 App 内启动 VPN 即可。

## 为什么能复活

iOS 的「受信任资产」更新会给 `gs-loc` 加上证书绑定，旧 WLoc 的 Self-signed CA 代理就算被用户信任也会被拒。

CVE-2026-114015 的证书链检查存在索引平移：BoringSSL 用畸形叶子（index 0，攻击者公钥）验握手签名，Security.framework 看到的是 index 1 起的**真实 Apple 证书链**，所以信任检查和证书绑定检查都通过。BoringLoc 把这条链路放进 PacketTunnel 的本地 HTTPS 代理，于是又能改 `gs-loc` 的响应。

适用于**尚未修复 CVE-2026-114015** 的 iOS/iPadOS（如 26.x、27.0–27.3 等；修复版本以 Apple 公告为准，例如 iOS/iPadOS 27.3.1、18.7.13）。修复后的系统会拒绝畸形链，BoringLoc 也无法工作。

## 功能

- **定位**：地图选点 / 地址搜索 / 定位当前点 / 锁定位置 / 高级锁定（海拔、水平/垂直精度）/ 还原定位 / 收藏当前点
- **工具**：收藏夹、输入经纬度（WGS‑84 / GCJ‑02 / BD‑09）、使用教程、定位服务设置入口、钉钉外勤打卡
- **日志**：独立调试日志 tab
- **锁定后提示**：弹窗引导打开「定位服务」页（`prefs:root=Privacy&path=LOCATION`，失败按 `App-Prefs` / App 设置页 / 手动路径兜底）
- **钉钉外勤**：保存企业 `corpId` 后，用 `dingtalk://dingtalkclient/page/link?url=...` 打开企业考勤页（`showmenu=false&dd_share=false&dd_progress=false`）
- **BoringSSL 本地代理**：`BoringLocationProxy` → `TLS12Server`（畸形叶 + 真实源站证书链）→ `OriginHTTPClient` → `RelocResponsePatcher`
- **响应改写**：Wi‑Fi（field 2）与基站（field 22/24）位置，支持 iOS 26.x 的 8 字节头 + 2 字节长度帧
- 拦截域名：`gs-loc.apple.com`、`gs-loc-cn.apple.com`、`gsp-ssl.ls.apple.com`、`bluedot.is.autonavi.com`、`bluedot.is.autonavi.com.gds.alibabadns.com`

## 工作流

```text
locationd
  → NEProxySettings.matchDomains（PacketTunnel 内）
  → 127.0.0.1:19090 BoringLocationProxy
  → TLS 1.2：malformed leaf + 真实源站证书链
  → POST /clls/wloc
  → OriginHTTPClient 请求真实 gs-loc
  → RelocResponsePatcher 改写 Wi‑Fi / 基站坐标
  → HTTP response → locationd
```

只改 **Wi‑Fi / 基站网络定位**，不是 GPS；室外 GPS 信号强时可能仍回到真实位置。系统定位缓存顽固时，按提示把「定位服务」关掉再打开即可。

## 构建

要求：macOS、Xcode（含 iphoneos SDK）、CocoaPods、iOS 16.0+。

```bash
git clone <your-fork-url> BoringLoc
cd BoringLoc
LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 pod install
./build_ipa.sh
# => build/BoringLoc-unsigned.ipa
```

说明：
- `build_ipa.sh` 用 `xcodebuild -project ... -target ...` 构建（不依赖 iOS Simulator runtime；本机 Xcode 16.2 未安装 iOS 18.2 simulator destination 时会报错）。
- Podfile 固定 `SwiftProtobuf 1.38.1`。它用了 Swift 6.2 的 `nonisolated` 类型修饰，Xcode 16.2（Swift 6.0）下需要去掉这些无害关键字；`build_ipa.sh` 会自动处理。
- 只有 Podfile / Podfile.lock 入库，`Pods/`、`build/` 不入库。

## 签名 / 安装

`BoringLoc-unsigned.ipa` 是**未签名**的，需用你自己的 Team 重签：

- App：`com.hrtt.apploc` — 需要 `com.apple.developer.networking.networkextension`（至少 `packet-tunnel-provider`）和 App Group `group.com.wlocapp.shared`
- Appex：`com.hrtt.apploc.tunnel` — 同上，嵌在 App 的 `PlugIns/WLocTunnel-iOS.appex`
- 如果换 Bundle ID / App Group：改两个 entitlements 与 `AppWLocConfig` 里的 `builtInAppGroupIdentifier`
- 也可直接 Xcode 打开 `WLocApp.xcworkspace` 配 Team，Run 到设备

## 使用

1. 打开 BoringLoc，在地图或搜索里选点
2. 点「锁定位置」→ 允许添加 VPN 配置
3. 弹窗点「去定位设置」→ 在「设置 → 隐私与安全性 → 定位服务」关闭后等 2 秒再打开
4. 如需钉钉：**工具 → 钉钉外勤打卡 → 保存企业 corpId → 打开钉钉外勤页面**

使用后要恢复真实定位：点还原图标 / 关闭 VPN，再关开定位服务。

## 已知限制

- 只在未修复 CVE-2026-114015 的 iOS 上有效；`trusted asset 1014/33` 不会阻止本方案（它走真实 Apple 链），但 **Apple 修复了 CVE 的版本会拒绝**，无法通过配置绕过。
- 只影响网络定位（Wi‑Fi / 基站），不是 GPS。与真实位置距离 >15 km 时 `locationd` 可能用 Wi‑Fi/基站回查导致回弹。
- `prefs:` / `App-Prefs:` 是系统私有 URL scheme；iOS 18+/27 可能只打开设置首页或忽略；此时会退回 App 设置页 / 手动指引。
- 钉钉深链需要安装钉钉；`corpId` 只存在本机 `UserDefaults`（key `BoringLoc.dingtalk.corpId.v1`）
- 当前是未签名 IPA；`xcodebuild` 构建通过，但真机端到端验证仍需自行完成。
- iOS 16+（新的 CryptoKit / SecTrustCopyCertificateChain）。

## 相关原项目与引用

- 原 WLoc（UI / 应用基础 / WLoc 响应逻辑）：[OpenHRTT/wloc](https://github.com/OpenHRTT/wloc)（MIT）
- CVE-2026-114015 公开 PoC 与思路：[acheong08/CVE-2026-114015](https://github.com/acheong08/CVE-2026-114015)
- 响应改写算法参考：[Reukix/Reloc2](https://github.com/Reukix/Reloc2)（AGPL-3.0；`RelocResponsePatcher.swift` 是其 `patchRelocResponse` 的 Swift 移植）
- 漏洞背景：Apple 安全公告（如 [iOS/iPadOS 27.3.1](https://support.apple.com/en-us/150281)、[iPadOS 17.7.12](https://support.apple.com/en-us/150284)）与 [Supernetworks: Never a Boring SSL](https://www.supernetworks.org/pages/blog/never-a-boring-ssl)

## 许可

- 本项目整体以 **AGPL-3.0** 发布（见 [LICENSE](LICENSE)）。；由于合并了 AGPL-3.0 的响应改写算法，整体按 AGPL-3.0 分发。
