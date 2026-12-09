<div align="center">

# VPN 分流助手 (VPN Split Helper)

**基于 Tauri 2 + Rust 构建的轻量级 macOS 科学上网本地分流工具**

[![Latest Release](https://img.shields.io/github/v/release/destinym/vpn-split-helper?style=flat-square)](https://github.com/destinym/vpn-split-helper/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20(Apple%20Silicon%20%2F%20Intel)-lightgrey?style=flat-square)](https://github.com/destinym/vpn-split-helper/releases/latest)
[![Apple Notarized](https://img.shields.io/badge/Apple-已签名并公证-success?style=flat-square)](https://github.com/destinym/vpn-split-helper/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](https://opensource.org/licenses/MIT)

[English](./README.md) | **简体中文**

</div>

---

**VPN 分流助手** 专为解决 macOS 用户**科学上网**时的本地分流痛点而生：告别开启科学上网后访问国内网站、视频、会议慢如蜗牛的问题，彻底解决**公司内网 / 零信任 VPN** 与 **科学上网** 同时开启时的路由冲突。

底层直接通过 macOS `PF_ROUTE` 内核原始 socket 批量写入路由表，**毫秒级完成 7,400+ 条本地分流规则的开启与还原**，打包后仅 ~7.5 MB，极致轻量无负担。

## ✨ 核心特性

- **多场景配置一键切换**
  - 内置「**公司**」「**家**」等场景配置，支持新建、编辑、复制与删除，每个场景独立保存自定义直连规则、公司内网 VPN 规则与网卡覆盖。
  - 日常在公司内网与居家零信任环境之间通勤，点击顶部场景标签即可**一键切换本地分流规则**并自动清理旧路由。
- **三路智能本地分流**
  - **国内直连（物理网卡 `en0` / `en1`）**：内置 7,400+ 条中国大陆 IP 段（`chnroute`）及自定义直连域名，访问国内网站、飞书/视频会议满速本地直连不绕路。
  - **科学上网通道（`utun*`）**：海外及默认流量顺畅走科学上网隧道。
  - **企业内网（公司零信任 VPN `utun*`）**：支持自定义内网域名与 CIDR 网段，精准路由至公司零信任 / 内网 VPN 接口，内外网互不干扰。
- **泛域名 Split DNS（`/etc/resolver`）**
  - 基于 macOS 原生 `/etc/resolver` 机制支持通配符域名分流解析（如 `*.corp.internal`），公司内网域名自动走企业 DNS，日常上网解析依旧极速。
- **毫秒级开启与还原**
  - 单次提权后通过 `PF_ROUTE` raw socket 直接与内核通信，告别传统脚本循环调用上千次 `/sbin/route` 子进程的漫长等待。
- **切网自动无感切换（0% 空闲 CPU）**
  - 可选安装 `LaunchDaemon` 后台守护进程，通过 `poll()` 监听内核 `PF_ROUTE` 网络事件。切换 Wi-Fi、连手机热点或休眠唤醒时自动重刷路由，**全程免输密码**。
- **一键分流验证 & 测速**
  - 内置批量连通性检测，一目了然展示目标域名的解析 IP、命中规则模式、实际出口网卡以及 ICMP/TCP 延迟。
- **Apple 官方签名公证 & 应用内自动更新**
  - 从 `v0.0.8` 起已完成 Apple Developer ID 签名与官方公证，下载拖入即可直接打开，无需命令行解除拦截。
  - 内置 Tauri 2 自动更新器（Ed25519 签名校验 + 实时下载进度），支持原生菜单栏状态同步与中英双语切换。

## 📦 下载与安装

前往 [GitHub Releases](https://github.com/destinym/vpn-split-helper/releases/latest) 下载最新版 `.dmg` 安装包：

| 芯片架构 | 安装包 |
| :--- | :--- |
| **Apple Silicon (M1 – M4)** | `VPNSplitHelper_*_aarch64.dmg` |
| **Intel Mac** | `VPNSplitHelper_*_x64.dmg` |

1. 双击打开下载的 `.dmg` 文件，将 **VPNSplitHelper** 拖入 `应用程序 (Applications)` 文件夹。
2. 直接双击启动即可使用（`v0.0.8` 及以上版本已通过 Apple 官方签名与公证）。

> **旧版本（`< v0.0.8`）或本地自编译无签名版本提示**：若系统提示「已损坏，无法打开」或「无法验证开发者」，在拖入 `Applications` 后执行以下命令即可：
> ```bash
> xattr -cr /Applications/VPNSplitHelper.app
> ```

## 🛠️ 本地源码构建

### 环境依赖
- macOS 及 Xcode Command Line Tools
- [Rust](https://www.rust-lang.org/tools/install)（stable 工具链）
- Tauri CLI（`cargo install tauri-cli`）

### 构建命令

```bash
# 运行单元测试
cargo test

# 本地构建 macOS .app 应用包（临时签名）
PATH="/usr/bin:$PATH" APPLE_SIGNING_IDENTITY="-" cargo tauri build --bundles app
```

## 📋 更新日志

查看 [CHANGELOG.md](./CHANGELOG.md) 获取完整版本变更记录。

## 💬 微信交流支持群

使用过程中遇到问题、或者有功能建议，欢迎扫码加入 **VPN 分流助手交流群**（若 7 天群二维码过期，可在 [GitHub Issues](https://github.com/destinym/vpn-split-helper/issues) 留言获取最新入群码）：

<img src="./assets/wechat-group.jpg" alt="VPN 分流助手交流群" width="220" />

## ☕ 请我喝杯咖啡 (Buy Me a Coffee)

如果 **VPN 分流助手** 帮到了你、省去了反复切换 VPN 的烦恼，欢迎请作者喝杯咖啡！你的支持将用于覆盖 Apple 开发者账号公证费用，并鼓励项目持续维护与迭代。

| 微信支付 (WeChat Pay) | 支付宝 (Alipay) |
| :---: | :---: |
| <img src="./assets/wechat-pay.jpg" alt="微信支付" width="220" /> | <img src="./assets/alipay.jpg" alt="支付宝" width="220" /> |

## 📄 开源协议

本项目基于 [MIT License](https://opensource.org/licenses/MIT) 开源。
