<div align="center">

<img src="./assets/banner.svg" alt="QuackUI Banner" width="100%"/>

<br/>

[![Release](https://img.shields.io/github/v/release/FanDuck/QuackUI?color=0284c7&style=for-the-badge)](https://github.com/FanDuck/QuackUI/releases)
[![License](https://img.shields.io/badge/License-MIT-059669?style=for-the-badge)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B%20Zero%20Deps-38bdf8?style=for-the-badge&logo=python&logoColor=white)](./app.py)
[![Cores](https://img.shields.io/badge/Engines-Xray%20%2B%20sing--box-0f766e?style=for-the-badge)](#支持协议矩阵)
[![OS](https://img.shields.io/badge/OS-Debian%20%2F%20Ubuntu-475569?style=for-the-badge&logo=debian&logoColor=white)](#快速安装)

<p>
  <strong>简体中文</strong> · <a href="./README_EN.md">English</a>
</p>

<p>
  <strong>轻量、本地优先、零第三方依赖的现代化双引擎（Xray + sing-box）网络基础设施管理控制台</strong><br/>
  由 <strong>FanDuck</strong> 打造 · 默认仅绑定 <code>127.0.0.1</code>，绝不向公网暴露管理端口
</p>

</div>

---

## 为什么选择 QuackUI v3.0？

传统代理面板往往默认暴露公网 Web 端口、依赖臃肿或界面杂乱。**QuackUI v3.0** 以商业级网络基础设施控制台（Modern Infrastructure Dashboard）标准重新打造，兼顾 **零公网暴露面、抗审查前沿协议、第一优先级防上报护盾与长时间无疲劳运维体验**：

| 特性维度 | QuackUI v3.0 | 传统面板（x-ui / 3x-ui） |
| :--- | :--- | :--- |
| **管理面安全性** | **零公网暴露**（严格监听 `127.0.0.1` + SSH 隧道访问） | 默认监听公网端口，易被测绘扫描识别 |
| **界面与交互体验** | **原创基础设施设计系统**（浅色/深色石板双主题、`Ctrl+K` 全局命令面板、右侧节点检视抽屉、交互式悬停图表） | 传统后台模板，长时使用视觉压力较大 |
| **内核与后量子加密** | **Xray + sing-box 双引擎**，原生支持 **ML-KEM-768 / ML-DSA-65 后量子加密** 与 **ShadowTLS v3** | 单一内核为主 |
| **第一优先级防上报盾** | **Xray + sing-box + nftables 三层联动**拦截 65+ 国内遥测 SDK / HTTPDNS / 国内 DoH，内置真实链路自检 | 需手工编写复杂路由规则 |
| **访问审计与家长守护** | 内置 **实时网站/应用访问审计**（分设备筛选、风险分级、一键拉黑域名、成人/博彩站点自动拦截） | 仅原始文本日志，难以直观排查 |
| **内核防火墙与传输优化** | 自动同步 `nftables` + **双向 TCP SYN MSS 钳制 (1360)** + **IPv6 `/64` 防扫描限流** + **QUIC 智能回退 H2** | 需手工维护系统防火墙与 MTU |
| **依赖与资源占用** | **纯 Python 3 标准库 + SQLite WAL**，零第三方包，内存占用 `< 50MB` | 独立重型依赖与构建链 |

---

## 架构概览

```mermaid
flowchart LR
    U["管理员浏览器<br/>http://127.0.0.1:8088"] -. "SSH 本地安全隧道<br/>(零公网面板端口)" .-> Q["QuackUI Console<br/>127.0.0.1:8088"]
    Q --> DB[("SQLite3 WAL<br/>流量 / 限额 / 访问审计")]
    Q --> NFT["nftables 原子热同步<br/>MSS 1360 钳制 + IPv6 防扫描"]
    Q --> X["Xray-core<br/>VLESS PQ / XHTTP / Vision / SS2022"]
    Q --> SB["sing-box<br/>AnyTLS / ShadowTLS v3 / Hy2 / TUIC"]
    X --> SHIELD{"Priority #1 防上报与家长护盾"}
    SB --> SHIELD
    SHIELD -->|"大陆域名 / 遥测 SDK / DoH / 不良站点"| BLK["Blackhole 阻断"]
    SHIELD -->|"全局 / AI 流媒体 / 自定义"| S5["住宅 SOCKS5 链式出站"]
    SHIELD -->|"常规外网 (纯加密 DoH + UseIPv4)"| DIR["VPS 纯净直出"]
```

---

## 支持协议矩阵

内置 **6 套场景化架构预设** 与渐进式折叠构建器，一键导出标准分享链接、离线 SVG 二维码与带防上报规则的 **Clash / Mihomo YAML**：

| 协议组合 | 驱动引擎 | 核心特性与适用场景 | 防火墙联动 |
| :--- | :--- | :--- | :--- |
| **VLESS + XHTTP + Reality (+ PQ)** | `Xray` | HTTP/2 流式分片 + `100-1000` 随机包长填充，可选 **ML-KEM-768 / ML-DSA-65 后量子加密** | 自动放行 TCP |
| **VLESS + Vision + Reality** | `Xray` | 极低延迟直连主力架构，XTLS-Vision 消除内层 TLS 指纹 | 自动放行 TCP |
| **AnyTLS** | `sing-box` | 动态包长填充序列消除嵌套隧道指纹，连接平滑复用 | 自动放行 TCP |
| **ShadowTLS v3 + SS-2022** | `sing-box` | 免证书真实 TLS 1.3 握手借壳，内层 `2022-blake3-aes-128-gcm` | 自动放行 TCP |
| **Hysteria 2** | `sing-box` | QUIC 高吞吐抗丢包，支持 Salamander 混淆与多端口动态跳跃 | 自动放行 UDP + **DNAT 跳跃** |
| **TUIC v5** | `sing-box` | 轻量 QUIC 0-RTT 多路复用 | 自动放行 UDP |
| **VMess / Trojan / SS-2022** | `Xray` | 支持 `TCP (Raw)` / `XHTTP` / `WebSocket` / `gRPC` 自由组合 | 自动放行对应端口 |

---

## 核心功能模块

- **总览控制台（Overview）**：一体式基础设施态势条、带十字准星悬停浮层的实时吞吐波形图、主机线性硬件指标条（CPU / 内存 / 负载 / 磁盘）、公网 IPv4/IPv6 隐私遮罩与点击复制。
- **节点与入站管理（Nodes & Inbounds）**：支持状态/引擎筛选、多列排序、批量启停/清零/导出/删除、右侧 **节点详情检视抽屉（Node Inspector）**，以及 **SSE 实时流式五维体检 & 中国大陆多城市 TCP 阻断探测**。
- **用户与接入设备（Users & Devices）**：跨节点统一管理客户端与家庭成员子设备凭据、流量配额（GB）与到期自动停用。
- **流量统计与分析（Traffic Analytics）**：`近 7 天 / 近 14 天` 时间窗口切换、上传 vs 下载双色对比柱状图（悬停查看明细）与各节点流量占比排行。
- **入出站与路由编排（Routing & Outbound）**：
  - **第一优先级大陆与防上报护盾**：优先级高于伪装层与家宽出站，支持一键真实代理回路 `6/6` 自检；
  - **住宅家宽 SOCKS5 链式出站**：支持快捷凭据串自动解析、出口 IP / 国家 / 延迟探测与三种分流模式；
  - **QUIC (`UDP 443`) 智能引导回退 HTTP/2**：消除跨洋 QUIC 限速与突发特征，同时不影响语音/游戏其他 UDP 端口。
- **访问内容审计（Access Audit）**：自动关联 Xray 域名嗅探日志，识别 80+ 常见网站与分类评级，支持成人/博彩不良站点自动阻断及一键封禁任意访问域名。
- **系统设置与核心维护（System Settings）**：在线升级/回退 `Xray-core` 历史版本（失败自动回滚）、热更新 `GeoIP/GeoSite/SRS`、一键部署 `sing-box`、全量 `.tar.gz` 灾备导出及独立隔离的高危操作区（Danger Zone）。

---

## 快速安装

支持 **Debian 12 / 13**、**Ubuntu 22.04 / 24.04**（`amd64` / `arm64`）：

```bash
git clone https://github.com/FanDuck/QuackUI.git
cd QuackUI
sudo bash install.sh
```

### 通过 SSH 本地隧道安全访问

在本地电脑终端执行（将 `YOUR_SERVER_IP` 替换为你的服务器 IP）：

```bash
ssh -N -L 8088:127.0.0.1:8088 root@YOUR_SERVER_IP
```

浏览器访问 **`http://127.0.0.1:8088`**，使用安装脚本生成的随机管理员密码登录即可（支持 `Ctrl + K` 全局命令搜索、`/` 快速搜索、`[` 折叠导航栏）。

<details>
<summary><b>升级与日常运维命令（点击展开）</b></summary>

```bash
# 查看服务运行状态与日志
sudo systemctl status quackui
sudo journalctl -u quackui -n 50 --no-pager

# 拉取最新版并重启控制台
cd /opt/quackui && git pull && sudo systemctl restart quackui
```

</details>

---

## 安全设计说明

- **默认零公网暴露**：控制台仅监听 `127.0.0.1:8088`，Xray Stats API 仅监听 `127.0.0.1:10085`。
- **强口令哈希与防爆破**：采用 `PBKDF2-SHA256`（100,000 次迭代 + 随机盐）存储于 `0600` 权限配置文件，连续失败自动冷却锁定。
- **纯加密 DNS 与配置防炸机**：内置 `1.1.1.1 / 8.8.8.8 / 9.9.9.9` 加密 DoH 引导，所有配置写入与版本切换均先通过 `xray run -test` / `sing-box check` 校验。

## 免责声明 & License

本项目仅用于网络基础设施技术学习、个人服务器运维与合法合规的跨地域网络研究，请严格遵守所在国家与地区的法律法规。

Licensed under the [MIT License](./LICENSE) © 2026 **FanDuck**.
