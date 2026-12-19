<div align="center">

<img src="./assets/banner.svg" alt="QuackUI Banner" width="100%"/>

<br/>

[![Release](https://img.shields.io/github/v/release/FanDuck/QuackUI?color=0284c7&style=for-the-badge)](https://github.com/FanDuck/QuackUI/releases)
[![License](https://img.shields.io/badge/License-MIT-059669?style=for-the-badge)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B%20Zero%20Deps-38bdf8?style=for-the-badge&logo=python&logoColor=white)](./app.py)
[![Cores](https://img.shields.io/badge/Engines-Xray%20%2B%20sing--box-0f766e?style=for-the-badge)](#highlights)

<p>
  <a href="./README.md">简体中文</a> · <strong>English</strong>
</p>

<p>
  <strong>Modern, Local-First, Zero-Dependency Dual-Engine (Xray + sing-box) Network Infrastructure Console</strong><br/>
  Built by <strong>FanDuck</strong> · Binds strictly to <code>127.0.0.1</code> — zero public management port exposure.
</p>

</div>

---

## Highlights (v3.0)

- **Modern Infrastructure Console UI**: Original Slate Cyan-Blue design system with crisp Light & Dark themes, pure Lucide SVG iconography, `Ctrl+K` global command palette, right-side Node Inspector drawer, batch operations, interactive hover charts, and dedicated **Users & Devices** and **Traffic Analytics** views.
- **Local-First Security**: Listens strictly on `127.0.0.1:8088` via SSH port forwarding. PBKDF2-SHA256 (100k iterations) salted auth, brute-force lockout, pure encrypted DoH DNS bootstrap, and `SQLite WAL` engine (< 50 MB RAM).
- **Dual-Engine & Post-Quantum Ready (Xray + sing-box)**:
  - **Xray-core**: `VLESS + XHTTP (100-1000 padding) + Reality`, Post-Quantum `ML-KEM-768` & `ML-DSA-65`, `VLESS + Vision + Reality`, `VMess`, `Trojan`, and `Shadowsocks-2022`.
  - **sing-box**: `AnyTLS`, `ShadowTLS v3 + SS2022`, `Hysteria 2` (Salamander + `nftables` UDP port hopping), and `TUIC v5`.
- **Priority #1 Mainland & Anti-Telemetry Shield**: Blocks 65+ telemetry/crash SDKs, HTTPDNS, Chinese DoH/DoT, and `.cn` / GeoIP-CN across Xray, sing-box, and `nftables` before disguise fallback or residential exits, with a built-in 6-point live proxy self-test.
- **Traffic Content Access Audit & Parental SafeGuard**: Real-time domain sniffing correlation, 80+ app/site catalog with risk grading, per-device client filtering, automatic adult/gambling site blocking (`geosite:category-porn`), and 1-click domain blacklisting.
- **Kernel Firewall & Trans-Pacific Transport Tuning**: Atomic `nftables` sync (preserving Fail2ban tables), bidirectional TCP SYN MSS clamping (`1360`), IPv6 `/64` anti-scanner rate limiting, and tunnel `UDP 443` QUIC-to-HTTP/2 smart fallback.
- **Residential SOCKS5 Chained Outbound & 5D Diagnostics**: Quick `ip:port:user:pass` parser, exit IP/ASN latency probe, live SSE 5D node health check with multi-city China TCP port probing, and Xray core version switcher with automatic rollback.

## Quick Start

Supported OS: **Debian 12 / 13**, **Ubuntu 22.04 / 24.04** (`amd64` / `arm64`).

```bash
git clone https://github.com/FanDuck/QuackUI.git
cd QuackUI
sudo bash install.sh
```

Forward the loopback port over SSH from your workstation:

```bash
ssh -N -L 8088:127.0.0.1:8088 root@YOUR_SERVER_IP
```

Open **`http://127.0.0.1:8088`** in your browser and sign in with the generated administrator password.

## License

[MIT License](./LICENSE) © 2026 **FanDuck**.
