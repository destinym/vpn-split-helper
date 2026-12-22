# Changelog

## v0.0.16 (2026-12-21)

### 🐛 Bug Fixes
- **macos**: ad-hoc resign standalone daemon helper and add timeout to DNS resolution (`27edc62`)

## v0.0.15 (2026-12-11)

### ✨ Features
- **ui**: add status badge for auto-detected corp VPN interface (`6b7405c`)

### 🐛 Bug Fixes
- **security**: harden Windows daemon, CLI/DNS/IO security, and CI pinning (`46c2276`)

## v0.0.14 (2026-12-10)

### ✨ Features
- **windows**: add Windows support, CI build, and updated README (`1ee5d6c`)

### 🐛 Bug Fixes
- **ci**: fix Windows UTF-8 changelog generation and update release notes (`c3a95eb`)

### 🔧 Other Changes
- remove WeChat support group section from README (`f890ecf`)
- **readme**: update descriptions for local split tunneling and profile switching (`3bf7d8d`)

## v0.0.13 (2026-12-09)

### ✨ Features
- **profiles**: add profile management and one-click scene switching (`17c6edd`)

## v0.0.12 (2026-12-08)

### ✨ Features
- **updater**: auto-popup update modal on new version and use red badge (`85b3876`)

## v0.0.11 (2026-12-08)

### ✨ Features
- **routes**: add one-click Save & Apply and auto-prune removed routes (`c042aee`)

## v0.0.10 (2026-12-08)

### 🐛 Bug Fixes
- **security**: harden daemon privileges, prevent TOCTOU/XSS, and validate inputs (`142937b`)

### 🔧 Other Changes
- split bilingual README and add WeChat group & Buy Me a Coffee QR codes (`c6241a2`)

## v0.0.9 (2026-12-07)

### ✨ Features
- **rules**: bundle default China IP list and fix outer VPN private IP label (`fc4939b`)

### 🐛 Bug Fixes
- **dns**: resolve custom direct domains after DNS route apply and filter fake IPs (`a097da1`)

### 🔧 Other Changes
- **app**: rename crate to vpn-split-helper and binary to VPNSplitHelper (`f036246`)

## v0.0.8 (2026-12-07)

### 🔧 Other Changes
- **release**: enable Apple code signing and notarization (`e6cd4fa`)

## v0.0.7 (2026-12-07)

### ✨ Features
- **dns**: support wildcard domain Split DNS via /etc/resolver (`a19defc`)

### 🔧 Other Changes
- **ci**: automate release changelog generation and GitHub release publishing (`82913bb`)

## v0.0.6 (2026-12-06)

### 🔧 Other Changes
- **ui**: hide version number from home page footer (`b1ab007`)

## v0.0.5 (2026-12-06)

### ✨ Features
- **ui**: move update indicator to bottom-left status pill and sync macOS menu bar badge (v0.0.5) (`409738c`)

## v0.0.4 (2026-12-06)

### 🐛 Bug Fixes
- **ui**: remove raw markdown heading from update banner and align action button (v0.0.4) (`8bd0edc`)

## v0.0.3 (2026-12-06)

### ✨ Features
- **updater**: add update modal with real-time download progress, native menu bar, and bilingual README (v0.0.3) (`9db11a8`)

## v0.0.2 (2026-12-06)

### ✨ Features
- **i18n**: add Chinese/English i18n switcher and generic placeholders (`91733a1`)

### 🔧 Other Changes
- use ASCII productName for clean DMG and Tauri latest.json updater generation (v0.0.2) (`088ee15`)

## v0.0.1 (2026-12-05)

### ✨ Features
- migrate to Tauri 2, PF_ROUTE batch engine, corp VPN rules, auto-switch daemon and release workflow (`fac3e48`)

### 🐛 Bug Fixes
- **ci**: avoid passing empty APPLE_CERTIFICATE env var when secret is unset (`eea08d8`)

### 🔧 Other Changes
- Initial commit: chnroute-rs macOS split-tunneling GUI (`66441f7`)
