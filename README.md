# VPN 分流助手 / VPN Split Helper

Lightweight macOS native split-tunneling utility built with **Tauri 2 + Rust**, powered by direct macOS `PF_ROUTE` kernel sockets.

轻量级 macOS 路由分流工具，基于 **Tauri 2 + Rust** 构建，直接通过 macOS `PF_ROUTE` 内核 socket 批量操作路由表，毫秒级完成 7,000+ 条规则的开启与还原。

## Features / 核心特性

- **Three-way Traffic Splitting / 三路智能分流**
  - China domestic IPs & custom direct domains → Local physical gateway (`en0`)
  - Global traffic → Outer VPN tunnel (`utun*`)
  - Custom corporate / internal domains & CIDRs → Corporate Zero-Trust / Internal VPN interface (`utun*`)
- **Millisecond Route Apply & Restore / 毫秒级开关**
  - Uses macOS `PF_ROUTE` raw socket in a single elevated process instead of spawning thousands of `/sbin/route` subprocesses.
- **Event-Driven Auto-Switch Daemon / 切网自动切换（后台守护）**
  - Optional `LaunchDaemon` listens to kernel `PF_ROUTE` events via `poll()` (0% idle CPU) and automatically switches routes without password prompts when changing Wi-Fi / hotspot or waking from sleep.
- **Route Verification & Latency Test / 分流验证 & 测速**
  - One-click batch check showing resolved IP, route mode, egress interface, and ICMP/TCP latency.
- **In-App Auto-Updater & i18n / 应用内自动更新 & 中英双语**
  - Built-in Tauri 2 updater with Ed25519 signature verification, real-time download progress, and Chinese / English UI switcher.

## Download / 下载安装

Download the latest `.dmg` from [GitHub Releases](https://github.com/destinym/vpn-split-helper/releases/latest):

- **Apple Silicon (M1–M4)**: `VPNSplitHelper_*_aarch64.dmg`
- **Intel Mac**: `VPNSplitHelper_*_x64.dmg`

> **macOS First Launch / 首次打开提示**：由于目前尚未进行 Apple 公证，如果安装后提示「已损坏，无法打开」或「无法验证开发者」，将应用拖入 `Applications` 后执行以下命令即可：
> ```bash
> xattr -cr /Applications/VPNSplitHelper.app
> ```

## Build from Source / 本地构建

```bash
# Run unit tests
cargo test

# Build macOS .app bundle
PATH="/usr/bin:$PATH" APPLE_SIGNING_IDENTITY="-" cargo tauri build --bundles app
```

## License

MIT
