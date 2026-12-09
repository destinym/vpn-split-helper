<div align="center">

# VPN Split Helper

**Lightweight macOS & Windows native local split-tunneling utility built with Tauri 2 + Rust**

[![Latest Release](https://img.shields.io/github/v/release/destinym/vpn-split-helper?style=flat-square)](https://github.com/destinym/vpn-split-helper/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-lightgrey?style=flat-square)](https://github.com/destinym/vpn-split-helper/releases/latest)
[![Apple Notarized](https://img.shields.io/badge/Apple-Signed%20%26%20Notarized-success?style=flat-square)](https://github.com/destinym/vpn-split-helper/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](https://opensource.org/licenses/MIT)

**English** | [简体中文](./README_CN.md)

</div>

---

**VPN Split Helper** solves the classic macOS & Windows VPN dilemma: slow domestic websites when connected to a global VPN, or routing conflicts when running both an external VPN and a corporate Zero-Trust / internal VPN at the same time.

Powered directly by macOS `PF_ROUTE` kernel raw sockets and Windows IP Helper API (`CreateIpForwardEntry2`), it applies and restores **7,400+ routing rules in milliseconds** with zero bloat.

## ✨ Key Features

- **Multi-Profile One-Click Switching**
  - Built-in **Office** and **Home** profiles (plus full create, edit, duplicate, and delete support), each with independent custom direct rules, corporate VPN rules, and interface overrides.
  - Switch between office intranet and home Zero-Trust setups in a single click — active routes and Split DNS are updated automatically while pruning stale entries.
- **Three-Way Intelligent Local Split Tunneling**
  - **Direct (Local Physical Gateway `en0` / `en1`)**: 7,400+ domestic IP CIDRs (`chnroute`) + custom direct domains for full-speed local access.
  - **Global VPN (`utun*`)**: International & default traffic routed smoothly through your primary VPN tunnel.
  - **Corporate / Zero-Trust VPN (`utun*`)**: Custom internal domains and CIDRs routed cleanly to your company Zero-Trust / enterprise VPN interface without conflicts.
- **Wildcard Split DNS (macOS `/etc/resolver` & Windows NRPT)**
  - Native `/etc/resolver` on macOS and NRPT (`Add-DnsClientNrptRule`) on Windows for wildcard domain matching (e.g., `*.corp.internal`), ensuring internal services resolve through corporate DNS while keeping normal queries fast.
- **Millisecond Route Apply & Restore**
  - Communicates directly with the OS kernel routing APIs in a single elevated process, instead of spawning thousands of slow `route` subprocesses.
- **Event-Driven Auto-Switch Daemon (0% Idle CPU)**
  - Optional `LaunchDaemon` on macOS (`PF_ROUTE`) or SYSTEM Scheduled Task on Windows (`NotifyRouteChange2` / `NotifyIpInterfaceChange`). Automatically reapplies or switches routes silently when switching Wi-Fi, tethering to a hotspot, or waking from sleep.
- **One-Click Route Verification & Latency Test**
  - Built-in batch diagnostics displaying resolved IP, matched route mode, egress interface, and ICMP/TCP latency at a glance.
- **Apple Signed & Notarized + In-App Auto-Updater**
  - Signed with Developer ID and notarized by Apple for seamless out-of-the-box launch.
  - Built-in Tauri 2 updater with Ed25519 signature verification, real-time download progress, native menu bar status badge, and Chinese / English UI switcher.

## 📦 Download & Install

Download the latest installer from [GitHub Releases](https://github.com/destinym/vpn-split-helper/releases/latest):

| Platform / Architecture | Package |
| :--- | :--- |
| **macOS Apple Silicon (M1 – M4)** | `VPNSplitHelper_*_aarch64.dmg` |
| **macOS Intel** | `VPNSplitHelper_*_x64.dmg` |
| **Windows 10 / 11 (x64)** | `VPNSplitHelper_*_x64-setup.exe` |

**macOS**:
1. Open the downloaded `.dmg` and drag **VPNSplitHelper** into your `Applications` folder.
2. Launch the app directly — starting from `v0.0.8`, macOS releases are **Apple code-signed and notarized**, so no Gatekeeper workarounds are required.

**Windows**:
1. Run the downloaded `*-setup.exe` installer (Windows builds are not Authenticode-signed yet; if SmartScreen prompts, click **More info → Run anyway**).
2. Enabling/disabling split routes or installing the background daemon will prompt for UAC administrator approval.
3. **VPN Client Notes**: If direct domestic routes time out while your VPN is connected, disable **Kill Switch / Firewall Leak Protection** in your VPN client. If wildcard Split DNS (`*.domain`) fails to resolve, disable **DNS Leak Protection** in your VPN client so queries to your local router DNS are not blocked.

> **Note for older builds (`< v0.0.8`) or self-built unsigned binaries**: If macOS reports the app cannot be verified, run `xattr -cr /Applications/VPNSplitHelper.app` after moving it to `Applications`.

## 🛠️ Build from Source

### Prerequisites
- macOS (Xcode Command Line Tools) or Windows 10/11 (Visual Studio C++ Build Tools + WebView2)
- [Rust](https://www.rust-lang.org/tools/install) (stable toolchain)
- Tauri CLI (`cargo install tauri-cli`)

### Commands

```bash
# Run unit tests
cargo test

# Build macOS .app bundle locally (ad-hoc signed)
PATH="/usr/bin:$PATH" APPLE_SIGNING_IDENTITY="-" cargo tauri build --bundles app

# Build Windows NSIS installer locally
cargo tauri build --bundles nsis
```

## 📋 Changelog

See [CHANGELOG.md](./CHANGELOG.md) for the full release history.

## 💬 WeChat Support Group

Have questions, feedback, or feature ideas? Scan the QR code below to join the **VPN Split Helper WeChat Group** (if the 7-day QR code has expired, feel free to open a [GitHub Issue](https://github.com/destinym/vpn-split-helper/issues) for a fresh link):

<img src="./assets/wechat-group.jpg" alt="WeChat Support Group" width="220" />

## ☕ Buy Me a Coffee

If **VPN Split Helper** saves you time and makes your daily workflow smoother, feel free to buy me a coffee! Your support helps cover the Apple Developer Program fee (for code signing & notarization) and motivates continued maintenance.

| WeChat Pay (微信支付) | Alipay (支付宝) |
| :---: | :---: |
| <img src="./assets/wechat-pay.jpg" alt="WeChat Pay" width="220" /> | <img src="./assets/alipay.jpg" alt="Alipay" width="220" /> |

## 📄 License

This project is licensed under the [MIT License](https://opensource.org/licenses/MIT).
