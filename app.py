#!/usr/bin/env python3
"""
QuackUI v3.0.1 - Lightweight, Local-First Dual-Engine (Xray + sing-box) Panel by FanDuck
Zero third-party Python dependencies. Pure Python 3 stdlib + SQLite3.
Listens on 127.0.0.1 by default (accessed via SSH tunnel).
"""

import base64
import datetime
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tarfile
import threading
import time
import urllib.request
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote_plus

VERSION = "3.0.1"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
CFG_PATH = os.path.join(BASE_DIR, "config.json")
DB_PATH = os.path.join(BASE_DIR, "quackui.db")
SB_CFG = os.path.join(BASE_DIR, "singbox.json")
CERT_DIR = os.path.join(BASE_DIR, "certs")
RULES_DIR = os.path.join(BASE_DIR, "rules")
XRAY_CFG = "/usr/local/etc/xray/config.json"
NFT_CFG = "/etc/nftables.conf"
NODE_INFO = "/root/node-info.txt"
CUSTOM_V6_IFACE = "/etc/network/interfaces.d/60-custom-v6"

SESSIONS = {}        # token -> expire_ts
LOGIN_FAILS = {}     # ip -> [count, block_until]
DB_LOCK = threading.Lock()
TRAFFIC_LOCK = threading.Lock()
PREV_COUNTERS = {}   # tag -> (up, down)
RATES = {"up": 0.0, "down": 0.0, "ts": 0.0}
RELEASES_CACHE = {"ts": 0.0, "items": []}


def load_cfg():
    with open(CFG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_cfg(cfg):
    with open(CFG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(CFG_PATH, 0o600)


def hash_password(password, salt_hex):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100000
    ).hex()


def run_cmd(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except Exception as e:
        return -1, "", str(e)


def db_conn():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db():
    with DB_LOCK, db_conn() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=1000")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS daily_traffic (
                date TEXT NOT NULL,
                tag TEXT NOT NULL,
                uplink INTEGER NOT NULL DEFAULT 0,
                downlink INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (date, tag)
            );
            CREATE TABLE IF NOT EXISTS node_meta (
                tag TEXT PRIMARY KEY,
                remark TEXT NOT NULL DEFAULT '',
                public_key TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                disabled_json TEXT NOT NULL DEFAULT '',
                engine TEXT NOT NULL DEFAULT 'xray',
                hop_range TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS kv_settings (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                time_str TEXT NOT NULL,
                client TEXT NOT NULL DEFAULT '主设备',
                src_ip TEXT NOT NULL DEFAULT '',
                node_tag TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL,
                root_domain TEXT NOT NULL,
                app_name TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '网页',
                risk TEXT NOT NULL DEFAULT 'safe',
                is_noise INTEGER NOT NULL DEFAULT 0,
                action TEXT NOT NULL DEFAULT 'direct',
                hits INTEGER NOT NULL DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS idx_access_ts ON access_logs(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_access_risk ON access_logs(risk);
            CREATE INDEX IF NOT EXISTS idx_access_root ON access_logs(root_domain);
        """)
        # Migrate older v2.0/v2.1 DBs missing engine/hop_range columns
        cols = {r[1] for r in conn.execute("PRAGMA table_info(node_meta)").fetchall()}
        if "engine" not in cols:
            conn.execute("ALTER TABLE node_meta ADD COLUMN engine TEXT NOT NULL DEFAULT 'xray'")
        if "hop_range" not in cols:
            conn.execute("ALTER TABLE node_meta ADD COLUMN hop_range TEXT NOT NULL DEFAULT ''")
        if "quota_gb" not in cols:
            conn.execute("ALTER TABLE node_meta ADD COLUMN quota_gb REAL NOT NULL DEFAULT 0")
        if "expire_date" not in cols:
            conn.execute("ALTER TABLE node_meta ADD COLUMN expire_date TEXT NOT NULL DEFAULT ''")
        if "pq_enc" not in cols:
            conn.execute("ALTER TABLE node_meta ADD COLUMN pq_enc TEXT NOT NULL DEFAULT ''")
        if "pq_verify" not in cols:
            conn.execute("ALTER TABLE node_meta ADD COLUMN pq_verify TEXT NOT NULL DEFAULT ''")
        if "spider_x" not in cols:
            conn.execute("ALTER TABLE node_meta ADD COLUMN spider_x TEXT NOT NULL DEFAULT ''")
    if os.path.exists(DB_PATH):
        os.chmod(DB_PATH, 0o600)

    # Seed existing reality-in metadata from /root/node-info.txt if not present
    info = read_node_info()
    if info.get("REALITY_PUB"):
        with DB_LOCK, db_conn() as conn:
            row = conn.execute("SELECT tag FROM node_meta WHERE tag='reality-in'").fetchone()
            if not row:
                conn.execute(
                    "INSERT INTO node_meta(tag, remark, public_key, enabled) VALUES(?,?,?,1)",
                    ("reality-in", "QuackUI-Reality-v6", info["REALITY_PUB"]),
                )


def read_node_info():
    info = {}
    if os.path.exists(NODE_INFO):
        with open(NODE_INFO, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    info[k.strip()] = v.strip()
    return info


def write_node_info(info):
    with open(NODE_INFO, "w", encoding="utf-8") as f:
        f.write("\n".join(f"{k}={v}" for k, v in info.items()) + "\n")
    os.chmod(NODE_INFO, 0o600)


def read_xray_cfg():
    with open(XRAY_CFG, "r", encoding="utf-8") as f:
        return json.load(f)


def ensure_xray_log_files():
    log_dir = "/var/log/xray"
    os.makedirs(log_dir, exist_ok=True)
    for fn in ("access.log", "error.log"):
        fp = os.path.join(log_dir, fn)
        if not os.path.exists(fp):
            open(fp, "a", encoding="utf-8").close()
        os.chmod(fp, 0o600)
    run_cmd(["chown", "-R", "xray:xray", log_dir], timeout=4)
    os.chmod(log_dir, 0o700)


def save_xray_cfg(cfg):
    if cfg.get("log", {}).get("access") not in (None, "", "none"):
        ensure_xray_log_files()
    tmp = "/usr/local/etc/xray/.config.tmp.json"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    code, out, err = run_cmd(["xray", "run", "-test", "-c", tmp])
    if code != 0:
        os.remove(tmp)
        detail = (err or out or "unknown error").splitlines()[-1]
        raise RuntimeError(f"Xray 配置校验失败: {detail}")
    shutil.move(tmp, XRAY_CFG)
    run_cmd(["systemctl", "reset-failed", "xray"], timeout=5)
    code, out, err = run_cmd(["systemctl", "restart", "xray"])
    if code != 0:
        raise RuntimeError(f"重启 Xray 失败: {err or out}")


def detect_default_v6_iface_and_prefix():
    code, out, _ = run_cmd(["ip", "-6", "route", "show", "default"], timeout=4)
    iface = "eth0"
    if code == 0 and out:
        m = re.search(r"dev\s+(\S+)", out)
        if m:
            iface = m.group(1)
    code, out, _ = run_cmd(["ip", "-6", "addr", "show", "dev", iface, "scope", "global"], timeout=4)
    addrs = re.findall(r"inet6\s+([0-9a-fA-F:]+)/(\d+)", out or "")
    if not addrs:
        raise RuntimeError(f"未在网卡 {iface} 上检测到全局 IPv6 地址")
    addr, plen = addrs[0]
    net = ipaddress.IPv6Interface(f"{addr}/{plen}").network
    prefix_4groups = ":".join(net.network_address.exploded.split(":")[:4])
    return iface, prefix_4groups, int(plen), addr


def detect_public_ipv4():
    code, out, _ = run_cmd(["ip", "-4", "route", "get", "1.1.1.1"], timeout=3)
    if code == 0 and out:
        m = re.search(r"src\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    return "127.0.0.1"


def generate_x25519():
    code, out, err = run_cmd(["xray", "x25519"])
    if code != 0:
        raise RuntimeError(f"生成 x25519 密钥失败: {err}")
    priv = pub = ""
    for line in out.splitlines():
        if "PrivateKey:" in line or "Private key:" in line:
            priv = line.split(":", 1)[1].strip()
        elif "PublicKey" in line or "Public key:" in line or "Password:" in line:
            pub = line.split(":", 1)[1].strip()
    if not priv or not pub:
        raise RuntimeError("解析 x25519 输出失败")
    return priv, pub


def generate_mldsa65():
    code, out, err = run_cmd(["xray", "mldsa65"])
    if code != 0:
        raise RuntimeError(f"生成 ML-DSA-65 后量子签名失败: {err}")
    seed = verify = ""
    for line in out.splitlines():
        if line.startswith("Seed:"):
            seed = line.split(":", 1)[1].strip()
        elif line.startswith("Verify:"):
            verify = line.split(":", 1)[1].strip()
    if not seed or not verify:
        raise RuntimeError("解析 mldsa65 输出失败")
    return seed, verify


def generate_vlessenc(mode="mlkem768"):
    code, out, err = run_cmd(["xray", "vlessenc"])
    if code != 0:
        raise RuntimeError(f"生成 VLESS Encryption 密钥失败: {err}")
    blocks = []
    cur_dec = cur_enc = ""
    for line in out.splitlines():
        s = line.strip()
        if s.startswith('"decryption":'):
            cur_dec = s.split('"')[3]
        elif s.startswith('"encryption":'):
            cur_enc = s.split('"')[3]
            if cur_dec and cur_enc:
                blocks.append((cur_dec, cur_enc))
                cur_dec = cur_enc = ""
    if not blocks:
        raise RuntimeError("解析 vlessenc 输出失败")
    if mode == "x25519":
        return blocks[0]
    return blocks[-1]


def get_meta_map():
    with DB_LOCK, db_conn() as conn:
        rows = conn.execute("SELECT * FROM node_meta").fetchall()
        return {r["tag"]: dict(r) for r in rows}


def set_meta(tag, remark=None, public_key=None, enabled=None, disabled_json=None, engine=None, hop_range=None, quota_gb=None, expire_date=None, pq_enc=None, pq_verify=None, spider_x=None):
    with DB_LOCK, db_conn() as conn:
        cur = conn.execute("SELECT * FROM node_meta WHERE tag=?", (tag,)).fetchone()
        if not cur:
            conn.execute(
                "INSERT INTO node_meta(tag, remark, public_key, enabled, disabled_json, engine, hop_range, quota_gb, expire_date, pq_enc, pq_verify, spider_x) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    tag,
                    remark if remark is not None else tag,
                    public_key if public_key is not None else "",
                    1 if enabled is None else int(enabled),
                    disabled_json if disabled_json is not None else "",
                    engine if engine is not None else "xray",
                    hop_range if hop_range is not None else "",
                    float(quota_gb) if quota_gb is not None else 0.0,
                    expire_date if expire_date is not None else "",
                    pq_enc if pq_enc is not None else "",
                    pq_verify if pq_verify is not None else "",
                    spider_x if spider_x is not None else "",
                ),
            )
        else:
            conn.execute(
                "UPDATE node_meta SET remark=?, public_key=?, enabled=?, disabled_json=?, engine=?, hop_range=?, quota_gb=?, expire_date=?, pq_enc=?, pq_verify=?, spider_x=? WHERE tag=?",
                (
                    remark if remark is not None else cur["remark"],
                    public_key if public_key is not None else cur["public_key"],
                    int(enabled) if enabled is not None else cur["enabled"],
                    disabled_json if disabled_json is not None else cur["disabled_json"],
                    engine if engine is not None else cur["engine"],
                    hop_range if hop_range is not None else cur["hop_range"],
                    float(quota_gb) if quota_gb is not None else float(cur["quota_gb"] or 0),
                    expire_date if expire_date is not None else (cur["expire_date"] or ""),
                    pq_enc if pq_enc is not None else (cur["pq_enc"] or ""),
                    pq_verify if pq_verify is not None else (cur["pq_verify"] or ""),
                    spider_x if spider_x is not None else (cur["spider_x"] if "spider_x" in cur.keys() else ""),
                    tag,
                ),
            )


def get_singbox_version():
    if not shutil.which("sing-box") and not os.path.exists("/usr/local/bin/sing-box"):
        return ""
    _, out, _ = run_cmd(["/usr/local/bin/sing-box", "version"], timeout=3)
    if out:
        parts = out.splitlines()[0].split()
        if len(parts) >= 3:
            return parts[2]
    return ""


def ensure_singbox_service():
    unit = "/etc/systemd/system/quackui-singbox.service"
    content = (
        "[Unit]\n"
        "Description=QuackUI sing-box Engine\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart=/usr/local/bin/sing-box run -c {SB_CFG}\n"
        "NoNewPrivileges=yes\n"
        "UMask=0077\n"
        "PrivateTmp=true\n"
        "PrivateDevices=true\n"
        "ProtectHome=true\n"
        "ProtectSystem=strict\n"
        "ProtectKernelTunables=true\n"
        "ProtectKernelModules=true\n"
        "ProtectControlGroups=true\n"
        "RestrictSUIDSGID=true\n"
        "LockPersonality=true\n"
        f"ReadWritePaths={BASE_DIR}\n"
        "Restart=always\n"
        "RestartSec=3\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    need_reload = True
    if os.path.exists(unit):
        try:
            with open(unit, "r", encoding="utf-8") as rf:
                if rf.read() == content:
                    need_reload = False
        except Exception:
            pass
    if need_reload:
        with open(unit, "w", encoding="utf-8") as f:
            f.write(content)
        run_cmd(["systemctl", "daemon-reload"], timeout=10)


def install_or_upgrade_singbox():
    import platform
    m = platform.machine()
    arch = "amd64" if m == "x86_64" else ("arm64" if m in ("aarch64", "arm64") else "")
    if not arch:
        raise RuntimeError(f"不支持的架构: {m}")
    req = urllib.request.Request(
        "https://api.github.com/repos/SagerNet/sing-box/releases/latest",
        headers={"User-Agent": f"QuackUI/{VERSION}"},
    )
    with urllib.request.urlopen(req, timeout=12) as r:
        ver = json.loads(r.read().decode("utf-8"))["tag_name"].lstrip("v")
    url = f"https://github.com/SagerNet/sing-box/releases/download/v{ver}/sing-box-{ver}-linux-{arch}.tar.gz"
    cmd = (
        f'curl -fsSL "{url}" -o /tmp/sb_up.tar.gz && tar -xzf /tmp/sb_up.tar.gz -C /tmp && '
        f'install -m 755 "/tmp/sing-box-{ver}-linux-{arch}/sing-box" /usr/local/bin/sing-box && '
        f'rm -rf /tmp/sb_up.tar.gz "/tmp/sing-box-{ver}-linux-{arch}"'
    )
    code, _, err = run_cmd(["bash", "-c", cmd], timeout=120)
    if code != 0:
        raise RuntimeError(f"安装 sing-box 失败: {err[-180:]}")
    ensure_singbox_service()
    if os.path.exists(SB_CFG) and read_singbox_cfg().get("inbounds"):
        run_cmd(["systemctl", "restart", "quackui-singbox"], timeout=10)
    return get_singbox_version()


def read_singbox_cfg():
    if os.path.exists(SB_CFG):
        try:
            with open(SB_CFG, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "log": {"level": "error"},
        "dns": {
            "servers": [
                {"tag": "cf-doh", "type": "https", "server": "1.1.1.1", "path": "/dns-query"},
                {"tag": "gg-doh", "type": "https", "server": "8.8.8.8", "path": "/dns-query"},
            ],
            "final": "cf-doh",
            "strategy": "ipv4_only",
        },
        "inbounds": [],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"default_domain_resolver": {"server": "cf-doh", "strategy": "ipv4_only"}},
    }


def save_singbox_cfg(cfg):
    ensure_singbox_service()
    if not cfg.get("inbounds"):
        with open(SB_CFG, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        run_cmd(["systemctl", "disable", "--now", "quackui-singbox"], timeout=10)
        return
    if not os.path.exists("/usr/local/bin/sing-box"):
        raise RuntimeError("请先在「内核与设置」中一键安装 sing-box 内核")
    tmp = SB_CFG + ".tmp.json"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    code, out, err = run_cmd(["/usr/local/bin/sing-box", "check", "-c", tmp], timeout=10)
    if code != 0:
        os.remove(tmp)
        raise RuntimeError(f"sing-box 配置校验失败: {(err or out)[-200:]}")
    shutil.move(tmp, SB_CFG)
    run_cmd(["systemctl", "reset-failed", "quackui-singbox"], timeout=5)
    code, out, err = run_cmd(["systemctl", "enable", "--now", "quackui-singbox"], timeout=10)
    code2, out2, err2 = run_cmd(["systemctl", "restart", "quackui-singbox"], timeout=10)
    if code2 != 0:
        raise RuntimeError(f"重启 sing-box 失败: {err2 or out2}")


def ensure_self_signed_cert(tag, sni):
    os.makedirs(CERT_DIR, exist_ok=True)
    crt = os.path.join(CERT_DIR, f"{tag}.crt")
    key = os.path.join(CERT_DIR, f"{tag}.key")
    code, _, err = run_cmd([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "3650", "-subj", f"/CN={sni}",
        "-addext", f"subjectAltName=DNS:{sni}", "-keyout", key, "-out", crt
    ], timeout=10)
    if code != 0:
        raise RuntimeError(f"生成自签证书失败: {err}")
    os.chmod(key, 0o600)
    return crt, key


def sync_nftables():
    """Auto-sync nftables firewall rules to match all active Xray + sing-box nodes (always keeps SSH 22)."""
    if not shutil.which("nft") or not os.path.exists(NFT_CFG):
        return
    xray_cfg = read_xray_cfg()
    sb_cfg = read_singbox_cfg()
    meta_map = get_meta_map()

    tcp_v4, tcp_v6, tcp_any = set(), set(), set()
    udp_v4, udp_v6, udp_any = set(), set(), set()
    hy2_hops = []  # (family, hop_range, listen_port)

    def add_port(listen, port, proto_kind, hop_range=""):
        if listen in ("127.0.0.1", "::1") or str(listen).startswith("/"):
            return
        is_v6_only = ":" in str(listen) and str(listen) != "::"
        is_v4_only = "." in str(listen) and str(listen) != "0.0.0.0"
        if proto_kind in ("tcp", "both"):
            if is_v6_only:
                tcp_v6.add(port)
            elif is_v4_only:
                tcp_v4.add(port)
            else:
                tcp_any.add(port)
        if proto_kind in ("udp", "both"):
            if is_v6_only:
                udp_v6.add(port)
            elif is_v4_only:
                udp_v4.add(port)
            else:
                udp_any.add(port)
        if hop_range and re.match(r"^\d+-\d+$", hop_range):
            fam = "ipv6" if is_v6_only else ("ipv4" if is_v4_only else "any")
            hy2_hops.append((fam, hop_range, port))

    for ib in xray_cfg.get("inbounds", []):
        if ib.get("tag") == "api":
            continue
        pkind = "both" if ib.get("protocol") == "shadowsocks" else "tcp"
        add_port(ib.get("listen", "0.0.0.0"), int(ib.get("port", 443)), pkind)

    for ib in sb_cfg.get("inbounds", []):
        tag = ib.get("tag", "")
        t = ib.get("type", "")
        pkind = "udp" if t in ("hysteria2", "tuic") else "tcp"
        hop = meta_map.get(tag, {}).get("hop_range", "") if t == "hysteria2" else ""
        add_port(ib.get("listen", "::"), int(ib.get("listen_port", 443)), pkind, hop)

    shield = get_cn_shield_cfg()
    cn_v4_dns = [ip for ip in CN_DOH_IPS if ":" not in ip]
    cn_v6_dns = [ip for ip in CN_DOH_IPS if ":" in ip]

    lines = [
        "#!/usr/sbin/nft -f",
        "# Managed by QuackUI - Preserves Fail2ban f2b-table",
        "table inet filter",
        "delete table inet filter",
        "table inet hy2_hop",
        "delete table inet hy2_hop",
        "",
        "table inet filter {",
        "    set v6_scan_meter {",
        "        type ipv6_addr",
        "        size 65535",
        "        flags dynamic,timeout",
        "        timeout 1m",
        "    }",
        "    chain input {",
        "        type filter hook input priority 0; policy drop;",
        "        ct state invalid drop",
        "        tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 drop",
        "        tcp flags & (fin|syn) == (fin|syn) drop",
        "        tcp flags & (syn|rst) == (syn|rst) drop",
        "        tcp flags & (fin|psh|urg) == (fin|psh|urg) drop",
        "        tcp flags & (syn|rst) == syn tcp option maxseg size 1361-65535 tcp option maxseg size set 1360",
        "        ct state established,related accept",
        "        iif lo accept",
        "        ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
        "        ip protocol icmp icmp type echo-request limit rate 5/second burst 10 packets accept",
        "        ip6 nexthdr icmpv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept",
        "        ip6 nexthdr icmpv6 icmpv6 type echo-request limit rate 5/second burst 10 packets accept",
        "        tcp dport 22 ct state new limit rate 25/minute burst 40 packets accept",
    ]
    v6_guarded_ports = sorted(tcp_v6 | tcp_any)
    if v6_guarded_ports:
        p_expr = ", ".join(str(p) for p in v6_guarded_ports)
        lines.append(
            f"        ip6 nexthdr tcp tcp dport {{ {p_expr} }} ct state new update @v6_scan_meter {{ ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 120/second burst 240 packets }} drop"
        )
    if tcp_any:
        lines.append(f"        tcp dport {{ {', '.join(str(p) for p in sorted(tcp_any))} }} accept")
    if tcp_v4:
        lines.append(f"        meta nfproto ipv4 tcp dport {{ {', '.join(str(p) for p in sorted(tcp_v4))} }} accept")
    if tcp_v6:
        lines.append(f"        meta nfproto ipv6 tcp dport {{ {', '.join(str(p) for p in sorted(tcp_v6))} }} accept")
    if udp_any:
        lines.append(f"        udp dport {{ {', '.join(str(p) for p in sorted(udp_any))} }} accept")
    if udp_v4:
        lines.append(f"        meta nfproto ipv4 udp dport {{ {', '.join(str(p) for p in sorted(udp_v4))} }} accept")
    if udp_v6:
        lines.append(f"        meta nfproto ipv6 udp dport {{ {', '.join(str(p) for p in sorted(udp_v6))} }} accept")
    for fam, hr, _ in hy2_hops:
        pref = "" if fam == "any" else f"meta nfproto {fam} "
        lines.append(f"        {pref}udp dport {hr} accept")

    lines += [
        "    }",
        "    chain forward { type filter hook forward priority 0; policy drop; }",
        "    chain output {",
        "        type filter hook output priority 0; policy accept;",
        "        oif lo accept",
        "        tcp flags & (syn|rst) == syn tcp option maxseg size 1361-65535 tcp option maxseg size set 1360",
        "        tcp dport { 25, 465, 587 } reject",
        "        tcp dport { 135, 137, 138, 139, 445 } drop",
        "        udp dport { 135, 137, 138, 139, 445 } drop",
    ]
    if shield.get("block_cn_doh", True):
        if cn_v4_dns:
            lines.append(f"        ip daddr {{ {', '.join(cn_v4_dns)} }} drop")
        if cn_v6_dns:
            lines.append(f"        ip6 daddr {{ {', '.join(cn_v6_dns)} }} drop")
    lines += [
        "    }",
        "}",
    ]

    if hy2_hops:
        lines += [
            "table inet hy2_hop {",
            "    chain prerouting {",
            "        type nat hook prerouting priority dstnat; policy accept;",
        ]
        for fam, hr, lp in hy2_hops:
            pref = "" if fam == "any" else f"meta nfproto {fam} "
            lines.append(f"        {pref}udp dport {hr} redirect to :{lp}")
        lines += ["    }", "}"]

    tmp = "/etc/nftables.conf.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    code, _, _ = run_cmd(["nft", "-c", "-f", tmp], timeout=5)
    if code == 0:
        shutil.move(tmp, NFT_CFG)
        run_cmd(["nft", "-f", NFT_CFG], timeout=5)
    else:
        os.remove(tmp)


def del_meta(tag):
    with DB_LOCK, db_conn() as conn:
        conn.execute("DELETE FROM node_meta WHERE tag=?", (tag,))


def sample_xray_traffic():
    """Poll Xray Stats API and persist deltas into SQLite."""
    code, out, _ = run_cmd(["xray", "api", "statsquery", "--server=127.0.0.1:10085"], timeout=4)
    if code != 0 or not out:
        return
    try:
        data = json.loads(out)
    except Exception:
        return

    cur_map = {}  # tag -> [up, down]
    for item in data.get("stat", []):
        name = item.get("name", "")
        val = int(item.get("value", 0))
        m = re.match(r"^inbound>>>(.+?)>>>traffic>>>(uplink|downlink)$", name)
        if not m:
            continue
        tag, direction = m.group(1), m.group(2)
        if tag == "api":
            continue
        pair = cur_map.setdefault(tag, [0, 0])
        if direction == "uplink":
            pair[0] = val
        else:
            pair[1] = val

    now = time.time()
    today = datetime.date.today().isoformat()
    tot_du = tot_dd = 0

    with TRAFFIC_LOCK:
        deltas = []
        for tag, (cu, cd) in cur_map.items():
            pu, pd = PREV_COUNTERS.get(tag, (None, None))
            if pu is None:
                # First poll after QuackUI start: record baseline without double counting
                PREV_COUNTERS[tag] = (cu, cd)
                continue
            du = cu - pu if cu >= pu else cu
            dd = cd - pd if cd >= pd else cd
            PREV_COUNTERS[tag] = (cu, cd)
            if du > 0 or dd > 0:
                deltas.append((today, tag, du, dd))
                tot_du += du
                tot_dd += dd

        if RATES["ts"] > 0 and now > RATES["ts"]:
            dt = now - RATES["ts"]
            RATES["up"] = tot_du / dt
            RATES["down"] = tot_dd / dt
        RATES["ts"] = now

    if deltas:
        with DB_LOCK, db_conn() as conn:
            for dt_str, tag, du, dd in deltas:
                conn.execute(
                    """
                    INSERT INTO daily_traffic(date, tag, uplink, downlink)
                    VALUES(?,?,?,?)
                    ON CONFLICT(date, tag) DO UPDATE SET
                        uplink = uplink + excluded.uplink,
                        downlink = downlink + excluded.downlink
                    """,
                    (dt_str, tag, du, dd),
                )


def enforce_node_limits():
    """Auto-disable active nodes that exceed their traffic quota or expiration date."""
    today = datetime.date.today().isoformat()
    meta_map = get_meta_map()
    if not meta_map:
        return
    tr = get_traffic_summary()["by_tag"]
    for tag, meta in meta_map.items():
        if not meta.get("enabled"):
            continue
        quota_gb = float(meta.get("quota_gb") or 0)
        exp = (meta.get("expire_date") or "").strip()
        exceeded = False
        if quota_gb > 0:
            used = tr.get(tag, {"up": 0, "down": 0})
            if (used["up"] + used["down"]) >= quota_gb * (1024 ** 3):
                exceeded = True
        if exp and today > exp:
            exceeded = True
        if exceeded:
            try:
                toggle_node(tag)
            except Exception:
                pass


def traffic_worker():
    tick = 0
    while True:
        try:
            sample_xray_traffic()
            tick += 1
            if tick % 12 == 0:  # Every ~60s check quota & expiration limits
                enforce_node_limits()
        except Exception:
            pass
        time.sleep(5)


def get_traffic_summary():
    today = datetime.date.today().isoformat()
    month_prefix = today[:7] + "%"
    since_14 = (datetime.date.today() - datetime.timedelta(days=13)).isoformat()

    with DB_LOCK, db_conn() as conn:
        t_row = conn.execute(
            "SELECT COALESCE(SUM(uplink),0) u, COALESCE(SUM(downlink),0) d FROM daily_traffic WHERE date=?",
            (today,),
        ).fetchone()
        m_row = conn.execute(
            "SELECT COALESCE(SUM(uplink),0) u, COALESCE(SUM(downlink),0) d FROM daily_traffic WHERE date LIKE ?",
            (month_prefix,),
        ).fetchone()
        a_row = conn.execute(
            "SELECT COALESCE(SUM(uplink),0) u, COALESCE(SUM(downlink),0) d FROM daily_traffic"
        ).fetchone()
        hist_rows = conn.execute(
            "SELECT date, SUM(uplink) u, SUM(downlink) d FROM daily_traffic WHERE date>=? GROUP BY date ORDER BY date ASC",
            (since_14,),
        ).fetchall()
        tag_rows = conn.execute(
            "SELECT tag, SUM(uplink) u, SUM(downlink) d FROM daily_traffic GROUP BY tag"
        ).fetchall()

    hist_map = {r["date"]: {"up": r["u"], "down": r["d"]} for r in hist_rows}
    daily_history = []
    for i in range(13, -1, -1):
        d = (datetime.date.today() - datetime.timedelta(days=i)).isoformat()
        v = hist_map.get(d, {"up": 0, "down": 0})
        daily_history.append({"date": d[5:], "up": v["up"], "down": v["down"]})

    by_tag = {r["tag"]: {"up": r["u"], "down": r["d"]} for r in tag_rows}

    with TRAFFIC_LOCK:
        up_rate = RATES["up"]
        down_rate = RATES["down"]

    return {
        "today": {"up": t_row["u"], "down": t_row["d"]},
        "month": {"up": m_row["u"], "down": m_row["d"]},
        "total": {"up": a_row["u"], "down": a_row["d"]},
        "up_rate": up_rate,
        "down_rate": down_rate,
        "daily_history": daily_history,
        "by_tag": by_tag,
    }


def make_qr_svg(text):
    code, out, _ = run_cmd(["qrencode", "-t", "SVG", "-m", "2", "--inline", "-o", "-", text], timeout=5)
    return out if (code == 0 and "<svg" in out) else ""


def format_node_view(ib, meta, traffic_by_tag):
    tag = ib.get("tag", "unknown")
    listen = str(ib.get("listen", "0.0.0.0"))
    port = ib.get("port", 443)
    proto = ib.get("protocol", "vless")
    settings = ib.get("settings", {})
    clients = settings.get("clients", [{}])
    uuid = clients[0].get("id", "") if clients else ""
    password = clients[0].get("password", "") if clients else ""
    flow = clients[0].get("flow", "") if clients else ""
    ss_method = settings.get("method", "")
    ss_pass = settings.get("password", "")

    ss = ib.get("streamSettings", {})
    net = ss.get("network", "raw")
    sec = ss.get("security", "none")
    rs = ss.get("realitySettings", {})
    tls_s = ss.get("tlsSettings", {})
    sni = ""
    sid = ""
    if sec == "reality":
        sni = (rs.get("serverNames") or [""])[0]
        sid = (rs.get("shortIds") or [""])[0]
    elif sec == "tls":
        sni = tls_s.get("serverName", "")

    path = ""
    if net == "xhttp":
        path = ss.get("xhttpSettings", {}).get("path", "/")
    elif net == "ws":
        path = ss.get("wsSettings", {}).get("path", "/")
    elif net == "grpc":
        path = ss.get("grpcSettings", {}).get("serviceName", "")

    remark = meta.get("remark") or tag
    pub = meta.get("public_key", "")
    pq_enc = meta.get("pq_enc") or ""
    pq_verify = meta.get("pq_verify") or ""
    spider_x = meta.get("spider_x") or ""
    enabled = bool(meta.get("enabled", 1))
    is_v6 = ":" in listen and listen != "::"

    addr = listen
    if listen in ("0.0.0.0", "::", "", "127.0.0.1"):
        addr = detect_public_ipv4()
    host_uri = f"[{addr}]" if ":" in addr and not addr.startswith("[") else addr
    net_clash = "tcp" if net == "raw" else net

    uri = ""
    clash_yaml = ""

    if proto == "vless":
        enc_val = pq_enc if pq_enc else "none"
        params = [f"encryption={quote(enc_val)}"]
        if flow and net == "raw" and sec == "reality":
            params.append(f"flow={quote(flow)}")
        params.append(f"security={sec}")
        if sec == "reality":
            params += [f"sni={quote(sni, safe='')}", "fp=chrome", f"pbk={quote(pub, safe='')}", f"sid={quote(sid, safe='')}"]
            if spider_x:
                params.append(f"spx={quote(spider_x, safe='')}")
            if pq_verify:
                params.append(f"pqv={quote(pq_verify, safe='')}")
        elif sec == "tls":
            params += [f"sni={quote(sni or 'YOUR_DOMAIN', safe='')}", "fp=chrome"]
        params.append(f"type={'tcp' if net == 'raw' else net}")
        if net in ("ws", "xhttp"):
            params.append(f"path={quote(path or '/', safe='')}")
            if net == "xhttp":
                xmode = ss.get("xhttpSettings", {}).get("mode", "auto")
                params.append(f"mode={quote(xmode, safe='')}")
            if sni:
                params.append(f"host={quote(sni, safe='')}")
        elif net == "grpc":
            params.append(f"serviceName={quote(path)}")
        uri = f"vless://{uuid}@{host_uri}:{port}?{'&'.join(params)}#{quote(remark)}"

        lines = [
            f"- name: {remark}",
            "  type: vless",
            f"  server: {addr}",
            f"  port: {port}",
            f"  uuid: {uuid}",
            f"  network: {net_clash}",
            "  udp: true",
        ]
        if sec in ("reality", "tls"):
            lines += ["  tls: true", f"  servername: {sni or 'YOUR_DOMAIN'}", "  client-fingerprint: chrome"]
            if flow and net == "raw":
                lines.append(f"  flow: {flow}")
        if sec == "reality":
            lines += ["  reality-opts:", f"    public-key: {pub}", f"    short-id: {sid}"]
        if net in ("ws", "xhttp"):
            lines += [f"  {net}-opts:", f"    path: {path or '/'}"]
        elif net == "grpc":
            lines += ["  grpc-opts:", f"    grpc-service-name: {path}"]
        clash_yaml = "\n".join(lines)

    elif proto == "vmess":
        vm_obj = {
            "v": "2",
            "ps": remark,
            "add": addr,
            "port": str(port),
            "id": uuid,
            "aid": "0",
            "scy": "auto",
            "net": "tcp" if net == "raw" else net,
            "type": "none",
            "host": sni,
            "path": path,
            "tls": "tls" if sec == "tls" else "",
            "sni": sni if sec == "tls" else "",
        }
        b64 = base64.b64encode(json.dumps(vm_obj, separators=(",", ":")).encode("utf-8")).decode("ascii")
        uri = f"vmess://{b64}"
        lines = [
            f"- name: {remark}",
            "  type: vmess",
            f"  server: {addr}",
            f"  port: {port}",
            f"  uuid: {uuid}",
            "  alterId: 0",
            "  cipher: auto",
            f"  network: {net_clash}",
            "  udp: true",
        ]
        if sec == "tls":
            lines += ["  tls: true", f"  servername: {sni or 'YOUR_DOMAIN'}"]
        if net == "ws":
            lines += ["  ws-opts:", f"    path: {path or '/'}"]
        elif net == "grpc":
            lines += ["  grpc-opts:", f"    grpc-service-name: {path}"]
        clash_yaml = "\n".join(lines)

    elif proto == "trojan":
        params = [f"security={sec}", f"type={'tcp' if net == 'raw' else net}"]
        if sec == "reality":
            params += [f"sni={quote(sni)}", "fp=chrome", f"pbk={quote(pub)}", f"sid={quote(sid)}"]
        elif sec == "tls":
            params += [f"sni={quote(sni or 'YOUR_DOMAIN')}", "fp=chrome"]
        if net == "ws":
            params.append(f"path={quote(path or '/')}")
        elif net == "grpc":
            params.append(f"serviceName={quote(path)}")
        uri = f"trojan://{quote(password)}@{host_uri}:{port}?{'&'.join(params)}#{quote(remark)}"
        lines = [
            f"- name: {remark}",
            "  type: trojan",
            f"  server: {addr}",
            f"  port: {port}",
            f"  password: {password}",
            f"  network: {net_clash}",
            "  udp: true",
        ]
        if sec in ("reality", "tls"):
            lines += [f"  sni: {sni or 'YOUR_DOMAIN'}", "  client-fingerprint: chrome"]
        if sec == "reality":
            lines += ["  reality-opts:", f"    public-key: {pub}", f"    short-id: {sid}"]
        if net == "ws":
            lines += ["  ws-opts:", f"    path: {path or '/'}"]
        elif net == "grpc":
            lines += ["  grpc-opts:", f"    grpc-service-name: {path}"]
        clash_yaml = "\n".join(lines)

    elif proto == "shadowsocks":
        userinfo = base64.urlsafe_b64encode(f"{ss_method}:{ss_pass}".encode("utf-8")).decode("ascii").rstrip("=")
        uri = f"ss://{userinfo}@{host_uri}:{port}#{quote(remark)}"
        clash_yaml = "\n".join([
            f"- name: {remark}",
            "  type: ss",
            f"  server: {addr}",
            f"  port: {port}",
            f"  cipher: {ss_method}",
            f"  password: {ss_pass}",
            "  udp: true",
        ])

    tr = traffic_by_tag.get(tag, {"up": 0, "down": 0})
    client_list = []
    if proto in ("vless", "vmess"):
        for idx, c in enumerate(clients):
            cname = c.get("email") or f"user-{idx+1}"
            cid = c.get("id", "")
            c_uri = uri.replace(uuid, cid, 1) if (uri and uuid and cid) else uri
            client_list.append({"name": cname, "id": cid, "uri": c_uri})
    elif proto == "trojan":
        for idx, c in enumerate(clients):
            cname = c.get("email") or f"user-{idx+1}"
            cpw = c.get("password", "")
            c_uri = uri.replace(quote(password), quote(cpw), 1) if (uri and password and cpw) else uri
            client_list.append({"name": cname, "id": cpw, "uri": c_uri})
    else:
        client_list.append({"name": "default", "id": ss_pass, "uri": uri})

    return {
        "tag": tag,
        "engine": "xray",
        "remark": remark,
        "enabled": enabled,
        "protocol": proto,
        "network": net,
        "security": sec,
        "listen": listen,
        "port": port,
        "is_v6": is_v6,
        "uuid": uuid or password or ss_pass,
        "ss_method": ss_method,
        "flow": flow,
        "sni": sni,
        "pub": pub,
        "sid": sid,
        "path": path,
        "pq_enc": bool(pq_enc),
        "pq_mldsa": bool(pq_verify),
        "hop_range": "",
        "quota_gb": float(meta.get("quota_gb") or 0),
        "expire_date": meta.get("expire_date") or "",
        "clients": client_list,
        "uri": uri,
        "clash_yaml": clash_yaml,
        "traffic": tr,
    }


def format_singbox_node_view(ib, meta, traffic_by_tag):
    tag = ib.get("tag", "sb-node")
    proto = ib.get("type", "anytls")
    listen = str(ib.get("listen", "::"))
    port = int(ib.get("listen_port", 443))
    users = ib.get("users") or [{}]
    u0 = users[0] if users else {}
    uuid = u0.get("uuid", "")
    pw = u0.get("password", "")
    sni = ib.get("tls", {}).get("server_name", "www.bing.com")
    remark = meta.get("remark") or tag
    enabled = bool(meta.get("enabled", 1))
    hop_range = meta.get("hop_range", "")
    is_v6 = ":" in listen and listen != "::"

    addr = detect_public_ipv4() if listen in ("0.0.0.0", "::", "", "127.0.0.1") else listen
    host_uri = f"[{addr}]" if ":" in addr and not addr.startswith("[") else addr

    uri = ""
    clash_yaml = ""
    net = "udp" if proto in ("hysteria2", "tuic") else "tcp"
    if proto == "anytls":
        uri = f"anytls://{quote(pw)}@{host_uri}:{port}?sni={quote(sni)}&insecure=1#{quote(remark)}"
        clash_yaml = "\n".join([
            f"- name: {remark}",
            "  type: anytls",
            f"  server: {addr}",
            f"  port: {port}",
            f"  password: {pw}",
            f"  sni: {sni}",
            "  skip-cert-verify: true",
            "  udp: true",
        ])
    elif proto == "hysteria2":
        mport_q = f"&mport={quote(hop_range)}" if hop_range else ""
        obfs = ib.get("obfs", {})
        obfs_pw = obfs.get("password", "") if obfs.get("type") == "salamander" else ""
        obfs_q = f"&obfs=salamander&obfs-password={quote(obfs_pw)}" if obfs_pw else ""
        uri = f"hysteria2://{quote(pw)}@{host_uri}:{port}?sni={quote(sni)}{mport_q}{obfs_q}&insecure=1#{quote(remark)}"
        lines = [
            f"- name: {remark}",
            "  type: hysteria2",
            f"  server: {addr}",
            f"  port: {port}",
            f"  password: {pw}",
            f"  sni: {sni}",
            "  skip-cert-verify: true",
        ]
        if obfs_pw:
            lines += ["  obfs: salamander", f"  obfs-password: {obfs_pw}"]
        if hop_range:
            lines.append(f"  ports: {hop_range}")
        clash_yaml = "\n".join(lines)
    elif proto == "shadowtls":
        sni = ib.get("handshake", {}).get("server", "www.bing.com")
        ss_method = meta.get("pq_enc") or "2022-blake3-aes-128-gcm"
        ss_pw = meta.get("pq_verify") or ""
        userinfo = base64.urlsafe_b64encode(f"{ss_method}:{ss_pw}".encode("utf-8")).decode("ascii").rstrip("=")
        plugin_opts = f"shadow-tls;host={sni};password={pw};version=3"
        uri = f"ss://{userinfo}@{host_uri}:{port}?plugin={quote(plugin_opts)}#{quote(remark)}"
        clash_yaml = "\n".join([
            f"- name: {remark}",
            "  type: ss",
            f"  server: {addr}",
            f"  port: {port}",
            f"  cipher: {ss_method}",
            f"  password: {ss_pw}",
            "  plugin: shadow-tls",
            "  plugin-opts:",
            f"    host: {sni}",
            f"    password: {pw}",
            "    version: 3",
        ])
    elif proto == "tuic":
        uri = f"tuic://{uuid}:{quote(pw)}@{host_uri}:{port}?sni={quote(sni)}&congestion_control=bbr&alpn=h3&allow_insecure=1#{quote(remark)}"
        clash_yaml = "\n".join([
            f"- name: {remark}",
            "  type: tuic",
            f"  server: {addr}",
            f"  port: {port}",
            f"  uuid: {uuid}",
            f"  password: {pw}",
            f"  sni: {sni}",
            "  alpn: [h3]",
            "  congestion-controller: bbr",
            "  skip-cert-verify: true",
            "  udp-relay-mode: native",
        ])

    client_list = []
    for idx, u in enumerate(users):
        uname = u.get("name") or f"user-{idx+1}"
        upw = u.get("password", "")
        uu = u.get("uuid", "")
        c_uri = uri
        if proto == "anytls":
            c_uri = f"anytls://{quote(upw)}@{host_uri}:{port}?sni={quote(sni)}&insecure=1#{quote(remark + '-' + uname)}"
        elif proto == "hysteria2":
            mport_q = f"&mport={quote(hop_range)}" if hop_range else ""
            c_uri = f"hysteria2://{quote(upw)}@{host_uri}:{port}?sni={quote(sni)}{mport_q}&insecure=1#{quote(remark + '-' + uname)}"
        elif proto == "tuic":
            c_uri = f"tuic://{uu}:{quote(upw)}@{host_uri}:{port}?sni={quote(sni)}&congestion_control=bbr&alpn=h3&allow_insecure=1#{quote(remark + '-' + uname)}"
        client_list.append({"name": uname, "id": f"{uu} / {upw}" if (uu and upw) else upw, "uri": c_uri})

    return {
        "tag": tag,
        "engine": "sing-box",
        "remark": remark,
        "enabled": enabled,
        "protocol": proto,
        "network": net,
        "security": "tls",
        "listen": listen,
        "port": port,
        "is_v6": is_v6,
        "uuid": f"{uuid} / {pw}" if (uuid and pw) else (pw or uuid),
        "ss_method": "",
        "flow": "",
        "sni": sni,
        "pub": "",
        "sid": "",
        "path": "",
        "hop_range": hop_range,
        "quota_gb": float(meta.get("quota_gb") or 0),
        "expire_date": meta.get("expire_date") or "",
        "clients": client_list,
        "uri": uri,
        "clash_yaml": clash_yaml,
        "traffic": traffic_by_tag.get(tag, {"up": 0, "down": 0}),
    }


def list_all_nodes(cfg, traffic_by_tag):
    meta_map = get_meta_map()
    nodes = []
    seen = set()
    for ib in cfg.get("inbounds", []):
        tag = ib.get("tag", "")
        if tag == "api":
            continue
        seen.add(tag)
        meta = dict(meta_map.get(tag, {"remark": tag, "public_key": "", "enabled": 1, "engine": "xray"}))
        meta["enabled"] = 1
        nodes.append(format_node_view(ib, meta, traffic_by_tag))

    sb_cfg = read_singbox_cfg()
    for ib in sb_cfg.get("inbounds", []):
        tag = ib.get("tag", "")
        if tag.startswith("ss-inner-"):
            continue
        seen.add(tag)
        meta = dict(meta_map.get(tag, {"remark": tag, "enabled": 1, "engine": "sing-box", "hop_range": ""}))
        meta["enabled"] = 1
        nodes.append(format_singbox_node_view(ib, meta, traffic_by_tag))

    for tag, meta in meta_map.items():
        if tag not in seen and not meta.get("enabled") and meta.get("disabled_json"):
            try:
                ib = json.loads(meta["disabled_json"])
                if meta.get("engine") == "sing-box":
                    nodes.append(format_singbox_node_view(ib, meta, traffic_by_tag))
                else:
                    nodes.append(format_node_view(ib, meta, traffic_by_tag))
            except Exception:
                pass
    return nodes


AI_STREAM_DOMAINS = [
    "domain:openai.com",
    "domain:chatgpt.com",
    "domain:oaistatic.com",
    "domain:oaiusercontent.com",
    "domain:anthropic.com",
    "domain:claude.ai",
    "domain:gemini.google.com",
    "domain:aistudio.google.com",
    "domain:generativelanguage.googleapis.com",
    "domain:perplexity.ai",
    "domain:netflix.com",
    "domain:nflxvideo.net",
    "domain:disneyplus.com",
    "domain:tiktok.com",
    "domain:tiktokv.com",
    "domain:byteoversea.com",
]

# Top-Priority Mainland China & Anti-Telemetry Shield Definitions
CN_TLDS = ("cn", "xn--fiqs8s", "xn--fiqz9s", "xn--55qx5d", "xn--io0a7i")

CN_CORE_DOMAINS = (
    "baidu.com", "qq.com", "weixin.qq.com", "wechat.com", "taobao.com", "tmall.com",
    "alicdn.com", "aliyun.com", "aliyuncs.com", "alipay.com", "jd.com", "163.com",
    "126.com", "126.net", "weibo.com", "bilibili.com", "hdslb.com", "zhihu.com",
    "douyin.com", "iesdouyin.com", "kuaishou.com", "meituan.com", "dianping.com",
    "pinduoduo.com", "xiaohongshu.com", "xhscdn.com", "csdn.net", "gitee.com",
    "oschina.net", "ctrip.com", "iqiyi.com", "youku.com", "sohu.com", "sogou.com",
    "360.cn", "huawei.com", "vmall.com", "xiaomi.com", "mi.com", "miui.com",
    "oppo.com", "vivo.com", "bytedance.com", "tencent.com", "cn.bing.com",
)

# Global non-CN connectivity checks & overseas CDNs mistakenly bundled inside geosite:cn (@cn)
# Prevents Android v2rayNG generate_204 (www.gstatic.com / connectivitycheck.gstatic.com) & Play/YouTube static assets from false-positive blocking
GLOBAL_NON_CN_BYPASS_DOMAINS = (
    "gstatic.com", "googleapis.com", "googleusercontent.com", "ggpht.com", "ytimg.com",
    "gvt1.com", "gvt2.com", "pki.goog", "1e100.net", "google.com",
    "captive.apple.com", "mzstatic.com", "cdn-apple.com", "icloud-content.com",
    "msftconnecttest.com", "msftncsi.com", "windowsupdate.com", "digicert.com", "lencr.org",
    "cp.cloudflare.com", "cloudflare.com", "firefox.com", "steamstatic.com", "akamaihd.net",
)

CN_TELEMETRY_DOMAINS = (
    # Alibaba / Umeng telemetry & tracking
    "umeng.com", "umengcloud.com", "umsns.com", "mmstat.com", "tanx.com", "ynuf.aliapp.org",
    # Tencent Bugly / Beacon / TPNS crash & telemetry reporting
    "bugly.qq.com", "trace.qq.com", "beacon.qq.com", "otheve.beacon.qq.com",
    "tpns.tencent.com", "rqd.qq.com", "pingma.qq.com",
    # Device fingerprint & analytics SDKs
    "sensorsdata.cn", "shuzilm.cn", "talkingdata.com", "cpatrk.net", "growingio.com",
    "tingyun.com", "bonree.com", "analysys.cn", "fraudmetrix.cn", "tongdun.net",
    # Push & mobile SDK trackers
    "jpush.cn", "jiguang.cn", "getui.com", "getui.net", "igexin.com", "mob.com", "sharesdk.cn",
    # ByteDance / Xiaomi / Huawei / Baidu / 360 telemetry endpoints
    "snssdk.com", "pstatp.com", "zijieapi.com", "mssdk.volces.com",
    "mistat.xiaomi.com", "data.mistat.xiaomi.com",
    "metrics.data.hicloud.com", "logservice.hicloud.com", "hicloud.com",
    "dbankcloud.cn", "dbankcloud.com",
    "hm.baidu.com", "pos.baidu.com", "cpro.baidu.com", "bdstatic.com", "baidustatic.com",
    "360safe.com", "qhupdate.com", "qhimg.com",
)

CN_DOH_DOMAINS = (
    "dns.alidns.com", "alidns.com", "doh.pub", "dot.pub", "sm2.doh.pub", "dns.pub",
    "dnspod.cn", "doh.360.cn", "dot.360.cn", "114dns.com", "dns.weixin.qq.com",
    "httpdns.alicdn.com", "httpdns.baidu.com", "httpdns.meituan.com",
    "httpdns.bilivideo.com", "httpdns.volcengineapi.com",
)

CN_DOH_IPS = (
    "223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1",
    "119.29.29.29", "119.28.28.28", "1.12.12.12", "120.53.53.53",
    "114.114.114.114", "114.114.115.115", "180.76.76.76",
    "101.226.4.6", "218.30.118.6", "123.125.81.6", "140.207.198.6",
    "180.184.1.1", "180.184.2.2",
)

# === Parental Guardian & Traffic Content Audit Engine ===
CN_TZ = datetime.timezone(datetime.timedelta(hours=8))
XRAY_ACCESS_LOG = "/var/log/xray/access.log"
XRAY_ERROR_LOG = "/var/log/xray/error.log"
SB_ACCESS_LOG = os.path.join(BASE_DIR, "singbox-access.log")
AUDIT_LOCK = threading.Lock()
AUDIT_CURSORS = {}   # filepath -> (inode, offset)
RECENT_SNIFFS = []   # list of [epoch_sec, domain]

ADULT_GAMBLING_DOMAINS = (
    "pornhub.com", "phncdn.com", "xvideos.com", "xnxx.com", "xhamster.com",
    "onlyfans.com", "fansly.com", "chaturbate.com", "stripchat.com", "spankbang.com",
    "redtube.com", "youporn.com", "tube8.com", "eporner.com", "beeg.com",
    "missav.com", "missav.ws", "missav.ai", "jable.tv", "javdb.com", "javbus.com",
    "javlibrary.com", "91porn.com", "t66y.com", "nhentai.net", "e-hentai.org",
    "exhentai.org", "ehgt.org", "hanime1.me", "hanime.tv", "rule34.xxx",
    "gelbooru.com", "danbooru.donmai.us", "dlsite.com", "fanza.co.jp", "dmm.co.jp",
    "bet365.com", "stake.com", "1xbet.com", "bwin.com", "pokerstars.com",
)

SITE_CATALOG = (
    # High-Risk Adult / NSFW / Gambling (risk='high')
    ("pornhub.com", "Pornhub (成人视频)", "不良/成人", "high"),
    ("phncdn.com", "Pornhub 媒体资源", "不良/成人", "high"),
    ("xvideos.com", "XVideos (成人视频)", "不良/成人", "high"),
    ("xnxx.com", "XNXX (成人视频)", "不良/成人", "high"),
    ("xhamster.com", "xHamster (成人视频)", "不良/成人", "high"),
    ("onlyfans.com", "OnlyFans (成人订阅)", "不良/成人", "high"),
    ("fansly.com", "Fansly (成人订阅)", "不良/成人", "high"),
    ("chaturbate.com", "Chaturbate (成人直播)", "不良/成人", "high"),
    ("stripchat.com", "Stripchat (成人直播)", "不良/成人", "high"),
    ("spankbang.com", "SpankBang (成人视频)", "不良/成人", "high"),
    ("redtube.com", "RedTube (成人视频)", "不良/成人", "high"),
    ("youporn.com", "YouPorn (成人视频)", "不良/成人", "high"),
    ("missav.com", "MissAV (成人视频)", "不良/成人", "high"),
    ("missav.ws", "MissAV (成人视频)", "不良/成人", "high"),
    ("missav.ai", "MissAV (成人视频)", "不良/成人", "high"),
    ("jable.tv", "Jable (成人视频)", "不良/成人", "high"),
    ("javdb.com", "JavDB (成人社区)", "不良/成人", "high"),
    ("javbus.com", "JavBus (成人社区)", "不良/成人", "high"),
    ("91porn.com", "91Porn (成人视频)", "不良/成人", "high"),
    ("t66y.com", "草榴社区 (成人论坛)", "不良/成人", "high"),
    ("nhentai.net", "nHentai (成人漫画)", "不良/成人", "high"),
    ("e-hentai.org", "E-Hentai (成人漫画)", "不良/成人", "high"),
    ("exhentai.org", "ExHentai (成人漫画)", "不良/成人", "high"),
    ("hanime1.me", "Hanime1 (成人动漫)", "不良/成人", "high"),
    ("hanime.tv", "Hanime (成人动漫)", "不良/成人", "high"),
    ("rule34.xxx", "Rule34 (成人插画)", "不良/成人", "high"),
    ("dlsite.com", "DLsite (同人作品)", "不良/成人", "high"),
    ("bet365.com", "Bet365 (网络博彩)", "不良/博彩", "high"),
    ("stake.com", "Stake (加密博彩)", "不良/博彩", "high"),
    ("1xbet.com", "1xBet (网络博彩)", "不良/博彩", "high"),

    # Teen Attention / Unrated Social & Chat Communities (risk='warn')
    ("x.com", "X / Twitter (含未分级内容)", "社交/社区", "warn"),
    ("twitter.com", "X / Twitter (含未分级内容)", "社交/社区", "warn"),
    ("t.me", "Telegram 电报", "社交/通讯", "warn"),
    ("telegram.org", "Telegram 电报", "社交/通讯", "warn"),
    ("telegram.me", "Telegram 电报", "社交/通讯", "warn"),
    ("tdesktop.com", "Telegram 客户端", "社交/通讯", "warn"),
    ("discord.com", "Discord 语音社区", "社交/社区", "warn"),
    ("discord.gg", "Discord 邀请链接", "社交/社区", "warn"),
    ("reddit.com", "Reddit 论坛 (含NSFW版块)", "社交/社区", "warn"),
    ("redd.it", "Reddit 短链", "社交/社区", "warn"),
    ("tiktok.com", "TikTok 海外短视频", "短视频", "warn"),
    ("tiktokv.com", "TikTok 海外短视频", "短视频", "warn"),
    ("instagram.com", "Instagram 社交", "社交/社区", "warn"),
    ("threads.net", "Threads 社交", "社交/社区", "warn"),
    ("facebook.com", "Facebook", "社交/社区", "warn"),
    ("twitch.tv", "Twitch 直播", "视频/直播", "warn"),
    ("pixiv.net", "Pixiv 插画社区", "社交/社区", "warn"),
    ("tumblr.com", "Tumblr 社区", "社交/社区", "warn"),
    ("snapchat.com", "Snapchat", "社交/通讯", "warn"),
    ("whatsapp.com", "WhatsApp", "社交/通讯", "warn"),

    # Video & Music Streaming
    ("youtube.com", "YouTube 视频", "视频影音", "safe"),
    ("youtu.be", "YouTube 视频", "视频影音", "safe"),
    ("netflix.com", "Netflix 奈飞", "视频影音", "safe"),
    ("disneyplus.com", "Disney+ 迪士尼", "视频影音", "safe"),
    ("spotify.com", "Spotify 音乐", "视频影音", "safe"),
    ("nicovideo.jp", "Niconico 动画", "视频影音", "safe"),
    ("vimeo.com", "Vimeo 视频", "视频影音", "safe"),

    # Games
    ("roblox.com", "Roblox 罗布乐思", "游戏娱乐", "safe"),
    ("rbxcdn.com", "Roblox 游戏资源", "游戏娱乐", "safe"),
    ("steampowered.com", "Steam 游戏商店", "游戏娱乐", "safe"),
    ("steamcommunity.com", "Steam 玩家社区", "游戏娱乐", "safe"),
    ("epicgames.com", "Epic Games", "游戏娱乐", "safe"),
    ("minecraft.net", "Minecraft 我的世界", "游戏娱乐", "safe"),
    ("xbox.com", "Xbox 游戏服务", "游戏娱乐", "safe"),
    ("playstation.com", "PlayStation", "游戏娱乐", "safe"),
    ("nintendo.com", "Nintendo 任天堂", "游戏娱乐", "safe"),
    ("riotgames.com", "拳头游戏 (LOL/Valorant)", "游戏娱乐", "safe"),
    ("hoyoverse.com", "HoYoverse 米哈游海外", "游戏娱乐", "safe"),

    # Study, AI & Dev Tools
    ("chatgpt.com", "ChatGPT", "学习/AI", "safe"),
    ("openai.com", "OpenAI", "学习/AI", "safe"),
    ("claude.ai", "Claude AI", "学习/AI", "safe"),
    ("anthropic.com", "Anthropic", "学习/AI", "safe"),
    ("gemini.google.com", "Google Gemini", "学习/AI", "safe"),
    ("perplexity.ai", "Perplexity AI 搜索", "学习/AI", "safe"),
    ("wikipedia.org", "维基百科 Wikipedia", "学习/百科", "safe"),
    ("khanacademy.org", "可汗学院 Khan Academy", "学习/教育", "safe"),
    ("duolingo.com", "多邻国 Duolingo", "学习/教育", "safe"),
    ("coursera.org", "Coursera 网课", "学习/教育", "safe"),
    ("github.com", "GitHub 代码托管", "开发/工具", "safe"),
    ("stackoverflow.com", "StackOverflow", "开发/工具", "safe"),
    ("notion.so", "Notion 笔记", "学习/工具", "safe"),

    # Search & General Portals
    ("google.com", "Google 搜索", "搜索/门户", "safe"),
    ("bing.com", "Bing 必应搜索", "搜索/门户", "safe"),
    ("duckduckgo.com", "DuckDuckGo 隐私搜索", "搜索/门户", "safe"),
    ("yahoo.com", "Yahoo 雅虎", "搜索/门户", "safe"),
    ("amazon.com", "Amazon 亚马逊", "购物/门户", "safe"),
    ("bbc.com", "BBC 新闻", "新闻资讯", "safe"),
    ("nytimes.com", "纽约时报", "新闻资讯", "safe"),
)

NOISE_DOMAIN_SUFFIXES = (
    "gstatic.com", "googleapis.com", "googlevideo.com", "ytimg.com", "ggpht.com",
    "1e100.net", "doubleclick.net", "googlesyndication.com", "googleanalytics.com",
    "googletagmanager.com", "google-analytics.com", "gvt1.com", "gvt2.com",
    "apple-dns.net", "icloud-content.com", "mzstatic.com", "itunes.apple.com",
    "configuration.apple.com", "xp.apple.com", "ess.apple.com", "push.apple.com",
    "msftconnecttest.com", "msftncsi.com", "windowsupdate.com", "live.net",
    "office.net", "digicert.com", "letsencrypt.org", "sectigo.com", "pki.goog",
    "cloudflare-dns.com", "one.one.one.one", "dns.google", "quad9.net",
    "akamaized.net", "akamaihd.net", "fastly.net", "cloudfront.net", "edgesuite.net",
    "fbcdn.net", "twimg.com", "cdninstagram.com", "tiktokcdn.com", "byteoversea.com",
    "oaistatic.com", "oaiusercontent.com", "discordapp.net", "steamstatic.com",
)


def get_monitor_cfg():
    default = {
        "enabled": True,
        "block_adult": False,
        "retention_days": 14,
    }
    with DB_LOCK, db_conn() as conn:
        row = conn.execute("SELECT v FROM kv_settings WHERE k='parental_monitor'").fetchone()
    if row and row["v"]:
        try:
            default.update(json.loads(row["v"]))
        except Exception:
            pass
    return default


def set_monitor_cfg(mon):
    with DB_LOCK, db_conn() as conn:
        conn.execute(
            "INSERT INTO kv_settings(k, v) VALUES('parental_monitor', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (json.dumps(mon, ensure_ascii=False),),
        )


def _extract_root_domain(host):
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    multi_tlds = ("co.uk", "org.uk", "com.hk", "com.tw", "co.jp", "ne.jp", "or.jp", "com.au", "com.sg", "gov.cn", "edu.cn", "com.cn")
    tail2 = ".".join(parts[-2:])
    if tail2 in multi_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def classify_visited_host(raw_host):
    h = (raw_host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return "", "", "未知", "其他", "safe", 1
    try:
        ipaddress.ip_address(h)
        return h, h, f"IP 直连 ({h})", "IP直连", "safe", 1
    except Exception:
        pass

    root = _extract_root_domain(h)
    is_noise = 1 if (
        h.startswith("ocsp.") or h.startswith("crl.")
        or any(h == ns or h.endswith("." + ns) for ns in NOISE_DOMAIN_SUFFIXES)
    ) else 0

    for dom, app_name, cat, risk in SITE_CATALOG:
        if h == dom or h.endswith("." + dom):
            return h, root, app_name, cat, risk, is_noise

    matched_cn, _ = is_cn_or_telemetry_domain(h)
    if matched_cn:
        return h, root, f"大陆/遥测 ({root})", "国内/上报", "safe", is_noise

    tld = h.rsplit(".", 1)[-1]
    if tld in ("xxx", "porn", "adult", "sex") or re.search(
        r"(^|[.-])(porn|xvideos|xnxx|hentai|jav|nsfw|sex|erotic|adult|camgirl|onlyfans|missav|casino|betting)([.-]|$)",
        h,
    ):
        return h, root, f"疑似不良站点 ({root})", "不良/高危", "high", 0

    if is_noise:
        return h, root, f"静态资源 ({root})", "底层资源", "safe", 1
    return h, root, root, "常规网页", "safe", 0


def parse_custom_blocked(raw_text):
    domains, ips = [], []
    for line in (raw_text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        for tok in re.split(r"[\s,;]+", line):
            item = tok.strip().lower()
            if not item:
                continue
            clean = item.removeprefix("domain:").removeprefix("full:")
            try:
                net = ipaddress.ip_network(clean, strict=False)
                ips.append(str(net))
                continue
            except Exception:
                pass
            if "." in clean and re.match(r"^[a-z0-9.*-]+$", clean):
                domains.append(clean.lstrip("*."))
    return list(dict.fromkeys(domains)), list(dict.fromkeys(ips))


def get_cn_shield_cfg():
    default = {
        "block_cn": True,
        "block_cn_ip": True,
        "block_telemetry": True,
        "block_cn_doh": True,
        "guard_disguise": True,
        "force_sniff": True,
        "block_bt": True,
        "block_private": True,
        "block_quic": True,
        "outbound_strategy": "UseIPv4",
        "custom_blocked": "",
    }
    with DB_LOCK, db_conn() as conn:
        row = conn.execute("SELECT v FROM kv_settings WHERE k='cn_shield'").fetchone()
    if row and row["v"]:
        try:
            default.update(json.loads(row["v"]))
        except Exception:
            pass
    return default


def set_cn_shield_cfg(shield):
    with DB_LOCK, db_conn() as conn:
        conn.execute(
            "INSERT INTO kv_settings(k, v) VALUES('cn_shield', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (json.dumps(shield, ensure_ascii=False),),
        )


def is_cn_or_telemetry_domain(host, custom_domains=()):
    h = (host or "").strip().lower()
    h = re.sub(r"^https?://", "", h).split("/", 1)[0].split(":", 1)[0].strip(".")
    if not h:
        return False, ""
    for tld in CN_TLDS:
        if h == tld or h.endswith("." + tld):
            return True, f".{tld} 大陆顶级域"
    if "httpdns." in h:
        return True, "国内 HTTPDNS 防绕过名单"
    for d in CN_TELEMETRY_DOMAINS:
        if h == d or h.endswith("." + d):
            return True, f"国内遥测/上报域名 ({d})"
    for d in CN_DOH_DOMAINS:
        if h == d or h.endswith("." + d):
            return True, f"国内加密 DNS ({d})"
    for d in CN_CORE_DOMAINS:
        if h == d or h.endswith("." + d):
            return True, f"中国大陆站点域名 ({d})"
    for d in custom_domains:
        if h == d or h.endswith("." + d):
            return True, f"自定义黑名单域名 ({d})"
    return False, ""


def validate_disguise_domain(domain, shield=None):
    """Enforce that CN domain blocking takes strict priority over disguise/masquerade targets."""
    sh = shield or get_cn_shield_cfg()
    if not (sh.get("guard_disguise", True) or sh.get("block_cn", True) or sh.get("block_telemetry", True)):
        return
    cust_doms, _ = parse_custom_blocked(sh.get("custom_blocked", ""))
    matched, reason = is_cn_or_telemetry_domain(domain, cust_doms)
    if matched:
        raise RuntimeError(
            f"最高优先级护盾拦截：禁止将 {domain}（{reason}）用作伪装域名，屏蔽大陆域名优先级高于伪装层"
        )


def ensure_singbox_cn_rulesets(force=False):
    """Download/cache official SagerNet geosite-cn.srs & geoip-cn.srs locally for sing-box 1.12+."""
    os.makedirs(RULES_DIR, exist_ok=True)
    sources = {
        "geosite-cn.srs": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
        "geoip-cn.srs": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
    }
    ok_map = {}
    for fname, url in sources.items():
        dst = os.path.join(RULES_DIR, fname)
        if os.path.exists(dst) and os.path.getsize(dst) > 1024 and not force:
            ok_map[fname] = dst
            continue
        tmp = dst + ".tmp"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"QuackUI/{VERSION}"})
            with urllib.request.urlopen(req, timeout=25) as resp, open(tmp, "wb") as f:
                shutil.copyfileobj(resp, f)
            if os.path.getsize(tmp) > 1024:
                shutil.move(tmp, dst)
                os.chmod(dst, 0o644)
                ok_map[fname] = dst
            elif os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            if os.path.exists(tmp):
                os.remove(tmp)
            if os.path.exists(dst) and os.path.getsize(dst) > 1024:
                ok_map[fname] = dst
    return ok_map


def get_socks5_cfg():
    default = {
        "enabled": False,
        "mode": "all",
        "host": "",
        "port": 1080,
        "username": "",
        "password": "",
        "custom_domains": "",
    }
    with DB_LOCK, db_conn() as conn:
        row = conn.execute("SELECT v FROM kv_settings WHERE k='socks5_outbound'").fetchone()
    if row and row["v"]:
        try:
            default.update(json.loads(row["v"]))
        except Exception:
            pass
    return default


def set_socks5_cfg(s5):
    with DB_LOCK, db_conn() as conn:
        conn.execute(
            "INSERT INTO kv_settings(k, v) VALUES('socks5_outbound', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (json.dumps(s5, ensure_ascii=False),),
        )


def test_socks5_connectivity(host, port, username="", password=""):
    host = (host or "").strip()
    port = int(port or 0)
    if not host or not (1 <= port <= 65535):
        raise RuntimeError("请填写正确的 SOCKS5 地址和端口")
    proxy_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    proxy_url = f"socks5h://{proxy_host}:{port}"
    cmd = ["curl", "-sS", "--max-time", "10", "-x", proxy_url]
    if username or password:
        cmd += ["--proxy-user", f"{username}:{password}"]
    cmd += ["-w", "\n%{time_total}", "https://ipinfo.io/json"]
    code, out, err = run_cmd(cmd, timeout=12)
    if code != 0 or not out:
        raise RuntimeError(f"SOCKS5 连接失败: {(err or '超时或认证错误')[-160:]}")
    lines = out.splitlines()
    latency_ms = 0
    if len(lines) >= 2:
        try:
            latency_ms = int(float(lines[-1]) * 1000)
            json_body = "\n".join(lines[:-1])
        except Exception:
            json_body = out
    else:
        json_body = out
    info = json.loads(json_body)
    return {
        "ip": info.get("ip", "-"),
        "country": info.get("country", "-"),
        "region": info.get("region", ""),
        "city": info.get("city", ""),
        "org": info.get("org", "-"),
        "latency_ms": latency_ms,
    }


def _rebuild_xray_routing(cfg, shield, s5):
    """Rebuild Xray routing & outbounds with CN/Telemetry Shield strictly at Priority #1."""
    strategy = shield.get("outbound_strategy", "UseIPv4")
    if strategy not in ("UseIPv4", "UseIPv4v6", "UseIPv6v4", "AsIs"):
        strategy = "UseIPv4"

    mon = get_monitor_cfg()
    if mon.get("enabled", True):
        cfg["log"] = {
            "loglevel": "info",
            "access": XRAY_ACCESS_LOG,
            "error": XRAY_ERROR_LOG,
            "dnsLog": False,
        }
    else:
        cfg["log"] = {"loglevel": "error", "access": "none", "dnsLog": False}

    # Tune Xray connection lifecycle & buffer size for mobile 5G / Wi-Fi switching & 4K streaming
    lvl0 = cfg.setdefault("policy", {}).setdefault("levels", {}).setdefault("0", {})
    lvl0.update({
        "handshake": 4,
        "connIdle": 300,
        "uplinkOnly": 1,
        "downlinkOnly": 2,
        "bufferSize": 512,
        "statsUserUplink": True,
        "statsUserDownlink": True,
    })

    # Ensure sniffing, low-latency TCP sockopt & Reality anti-replay window (180s) on proxy inbounds
    for ib in cfg.get("inbounds", []):
        if ib.get("tag") == "api" or ib.get("protocol") == "dokodemo-door":
            continue
        if shield.get("force_sniff", True):
            ib["sniffing"] = {
                "enabled": True,
                "destOverride": ["http", "tls", "quic"],
                "routeOnly": True,
            }
        ss = ib.setdefault("streamSettings", {})
        if ib.get("protocol") != "shadowsocks":
            ib_sock = ss.setdefault("sockopt", {})
            ib_sock.update({
                "tcpFastOpen": True,
                "tcpNoDelay": True,
                "tcpKeepAliveIdle": 120,
                "tcpKeepAliveInterval": 30,
                "tcpMptcp": True,
            })
        if ss.get("security") == "reality" and "realitySettings" in ss:
            if ss["realitySettings"].get("maxTimeDiff") in (None, 0, 60000):
                ss["realitySettings"]["maxTimeDiff"] = 180000

    outbounds = [ob for ob in cfg.get("outbounds", []) if ob.get("tag") != "socks5-out"]
    has_block = False
    for ob in outbounds:
        if ob.get("tag") == "direct":
            ob_sock = ob.setdefault("streamSettings", {}).setdefault("sockopt", {})
            ob_sock.update({
                "domainStrategy": strategy,
                "tcpFastOpen": True,
                "tcpNoDelay": True,
                "tcpKeepAliveIdle": 120,
                "tcpKeepAliveInterval": 30,
            })
        elif ob.get("tag") == "block":
            has_block = True
    if not has_block:
        outbounds.append({"protocol": "blackhole", "tag": "block"})

    # 100% Pure Encrypted DoH DNS + bootstrap hosts (zero cold-start plaintext UDP 53 leaks)
    cfg["dns"] = {
        "hosts": {
            "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
            "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
            "dns.google": ["8.8.8.8", "8.8.4.4"],
            "dns.quad9.net": ["9.9.9.9", "149.112.112.112"],
        },
        "servers": [
            "https+local://1.1.1.1/dns-query",
            "https+local://8.8.8.8/dns-query",
            "https+local://9.9.9.9/dns-query",
        ],
        "queryStrategy": "UseIPv4" if strategy == "UseIPv4" else "UseIP",
        "disableFallbackIfMatch": True,
    }

    new_rules = [{"inboundTag": ["api"], "outboundTag": "api"}]
    cust_doms, cust_ips = parse_custom_blocked(shield.get("custom_blocked", ""))

    # === PRIORITY #1: Mainland China Domain, Telemetry, Parental SafeGuard & Encrypted DNS Shield ===
    if mon.get("block_adult", False):
        adult_rules = ["geosite:category-porn"] + [f"domain:{d}" for d in ADULT_GAMBLING_DOMAINS] + [
            r"regexp:(^|[.-])(porn|pornhub|xvideos|xnxx|xhamster|missav|javdb|javbus|onlyfans|chaturbate|stripchat|91porn|nhentai)([.-]|$)"
        ]
        new_rules.append({"type": "field", "domain": adult_rules, "outboundTag": "block"})
    if cust_doms:
        new_rules.append({"type": "field", "domain": [f"domain:{d}" for d in cust_doms], "outboundTag": "block"})
    if cust_ips:
        new_rules.append({"type": "field", "ip": cust_ips, "outboundTag": "block"})
    if shield.get("block_telemetry", True):
        tel_list = [f"domain:{d}" for d in CN_TELEMETRY_DOMAINS] + [r"regexp:(^|\.)httpdns\."]
        new_rules.append({"type": "field", "domain": tel_list, "outboundTag": "block"})
    if shield.get("block_cn_doh", True):
        new_rules.append({"type": "field", "domain": [f"domain:{d}" for d in CN_DOH_DOMAINS], "outboundTag": "block"})
        new_rules.append({"type": "field", "ip": list(CN_DOH_IPS), "outboundTag": "block"})
    if shield.get("block_cn", True):
        strict_cn = [f"domain:{t}" for t in CN_TLDS] + [f"domain:{d}" for d in CN_CORE_DOMAINS]
        new_rules.append({"type": "field", "domain": strict_cn, "outboundTag": "block"})
        s5_all = bool(s5.get("enabled") and s5.get("host") and s5.get("mode", "all") == "all")
        bypass_tag = "socks5-out" if s5_all else "direct"
        new_rules.append({
            "type": "field",
            "domain": [f"domain:{d}" for d in GLOBAL_NON_CN_BYPASS_DOMAINS],
            "outboundTag": bypass_tag,
        })
        new_rules.append({"type": "field", "domain": ["geosite:cn", "geosite:geolocation-cn"], "outboundTag": "block"})
    if shield.get("block_cn_ip", True):
        new_rules.append({"type": "field", "ip": ["geoip:cn"], "outboundTag": "block"})

    # === PRIORITY #2: LAN & BitTorrent Abuse Shield ===
    if shield.get("block_private", True):
        new_rules.append({"type": "field", "ip": ["geoip:private"], "outboundTag": "block"})
    if shield.get("block_bt", True):
        new_rules.append({"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"})
    if shield.get("block_quic", True):
        new_rules.append({"type": "field", "network": "udp", "port": 443, "outboundTag": "block"})

    # === PRIORITY #3: Optional Residential SOCKS5 Outbound ===
    if s5.get("enabled") and s5.get("host"):
        server_obj = {"address": s5["host"], "port": int(s5["port"])}
        if s5.get("username") or s5.get("password"):
            server_obj["users"] = [{"user": s5.get("username", ""), "pass": s5.get("password", "")}]
        outbounds.append({
            "protocol": "socks",
            "tag": "socks5-out",
            "settings": {"servers": [server_obj]},
        })

        mode = s5.get("mode", "all")
        custom_list = []
        for raw_d in re.split(r"[\s,;]+", s5.get("custom_domains") or ""):
            d = raw_d.strip().lower()
            if d and "." in d:
                custom_list.append(d if ":" in d else f"domain:{d}")

        if mode == "all":
            new_rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "socks5-out"})
        elif mode == "ai_stream":
            domains = list(dict.fromkeys(AI_STREAM_DOMAINS + custom_list))
            new_rules.append({"type": "field", "domain": domains, "outboundTag": "socks5-out"})
        elif mode == "custom":
            if not custom_list:
                raise RuntimeError("自定义分流模式请至少填写一个域名")
            new_rules.append({"type": "field", "domain": custom_list, "outboundTag": "socks5-out"})

    cfg["outbounds"] = outbounds
    routing = cfg.setdefault("routing", {})
    routing["domainStrategy"] = "IPIfNonMatch"
    routing["rules"] = new_rules


def _rebuild_singbox_routing(sb_cfg, shield, s5):
    """Rebuild sing-box 1.12+ route & rule_set with CN/Telemetry Shield strictly at Priority #1."""
    outbounds = [ob for ob in sb_cfg.get("outbounds", []) if ob.get("tag") not in ("socks5-out", "block")]
    if not any(ob.get("tag") == "direct" for ob in outbounds):
        outbounds.insert(0, {"type": "direct", "tag": "direct"})

    mon = get_monitor_cfg()
    if mon.get("enabled", True):
        sb_cfg["log"] = {"level": "info", "output": SB_ACCESS_LOG, "timestamp": True}
    else:
        sb_cfg["log"] = {"level": "error"}
    strategy = shield.get("outbound_strategy", "UseIPv4")
    sb_strat = {
        "UseIPv4": "ipv4_only",
        "UseIPv4v6": "prefer_ipv4",
        "UseIPv6v4": "prefer_ipv6",
    }.get(strategy, "")
    dns = {
        "servers": [
            {"tag": "cf-doh", "type": "https", "server": "1.1.1.1", "path": "/dns-query"},
            {"tag": "gg-doh", "type": "https", "server": "8.8.8.8", "path": "/dns-query"},
        ],
        "final": "cf-doh",
    }
    if sb_strat:
        dns["strategy"] = sb_strat
    sb_cfg["dns"] = dns

    route = sb_cfg.setdefault("route", {})
    resolver = {"server": "cf-doh"}
    if sb_strat:
        resolver["strategy"] = sb_strat
    route["default_domain_resolver"] = resolver

    srs_map = {}
    if shield.get("block_cn", True) or shield.get("block_cn_ip", True):
        srs_map = ensure_singbox_cn_rulesets(force=False)

    rule_sets = []
    if shield.get("block_cn", True) and "geosite-cn.srs" in srs_map:
        rule_sets.append({
            "type": "local", "tag": "geosite-cn", "format": "binary", "path": srs_map["geosite-cn.srs"]
        })
    if shield.get("block_cn_ip", True) and "geoip-cn.srs" in srs_map:
        rule_sets.append({
            "type": "local", "tag": "geoip-cn", "format": "binary", "path": srs_map["geoip-cn.srs"]
        })
    if rule_sets:
        route["rule_set"] = rule_sets
    else:
        route.pop("rule_set", None)

    rules = []
    if shield.get("force_sniff", True):
        rules.append({"action": "sniff"})

    cust_doms, cust_ips = parse_custom_blocked(shield.get("custom_blocked", ""))

    # === PRIORITY #1: Mainland China Domain, Telemetry, Parental SafeGuard & Encrypted DNS Shield ===
    if mon.get("block_adult", False):
        rules.append({"domain_suffix": list(ADULT_GAMBLING_DOMAINS) + [".xxx", ".porn", ".adult", ".sex"], "action": "reject"})
        rules.append({"domain_keyword": ["pornhub", "xvideos", "xnxx", "missav", "javdb", "javbus", "91porn", "nhentai", "chaturbate", "stripchat"], "action": "reject"})
    if cust_doms:
        rules.append({"domain_suffix": cust_doms, "action": "reject"})
    if cust_ips:
        rules.append({"ip_cidr": cust_ips, "action": "reject"})
    if shield.get("block_telemetry", True):
        rules.append({"domain_suffix": list(CN_TELEMETRY_DOMAINS), "action": "reject"})
        rules.append({"domain_keyword": ["httpdns."], "action": "reject"})
    if shield.get("block_cn_doh", True):
        doh_cidrs = [ip if "/" in ip else (f"{ip}/128" if ":" in ip else f"{ip}/32") for ip in CN_DOH_IPS]
        rules.append({"domain_suffix": list(CN_DOH_DOMAINS), "action": "reject"})
        rules.append({"ip_cidr": doh_cidrs, "action": "reject"})
    if shield.get("block_cn", True):
        tld_suffixes = [f".{t}" for t in CN_TLDS] + list(CN_CORE_DOMAINS)
        rules.append({"domain_suffix": tld_suffixes, "action": "reject"})
        s5_all = bool(s5.get("enabled") and s5.get("host") and s5.get("mode", "all") == "all")
        rules.append({
            "domain_suffix": list(GLOBAL_NON_CN_BYPASS_DOMAINS),
            "outbound": "socks5-out" if s5_all else "direct",
        })
        if "geosite-cn.srs" in srs_map:
            rules.append({"rule_set": ["geosite-cn"], "action": "reject"})
    if shield.get("block_cn_ip", True) and "geoip-cn.srs" in srs_map:
        rules.append({"rule_set": ["geoip-cn"], "action": "reject"})

    # === PRIORITY #2: LAN & BitTorrent Abuse Shield ===
    if shield.get("block_private", True):
        rules.append({"ip_is_private": True, "action": "reject"})
    if shield.get("block_bt", True):
        rules.append({"protocol": "bittorrent", "action": "reject"})
    if shield.get("block_quic", True):
        rules.append({"network": ["udp"], "port": [443], "action": "reject"})

    # === PRIORITY #3: Optional Residential SOCKS5 Outbound ===
    if s5.get("enabled") and s5.get("host"):
        ob = {"type": "socks", "tag": "socks5-out", "server": s5["host"], "server_port": int(s5["port"])}
        if s5.get("username") or s5.get("password"):
            ob["username"] = s5.get("username", "")
            ob["password"] = s5.get("password", "")
        outbounds.append(ob)

        mode = s5.get("mode", "all")
        custom_domains = []
        for raw_d in re.split(r"[\s,;]+", s5.get("custom_domains") or ""):
            d = raw_d.strip().lower().removeprefix("domain:")
            if d and "." in d:
                custom_domains.append(d)

        if mode == "all":
            route["final"] = "socks5-out"
        else:
            route["final"] = "direct"
            if mode == "ai_stream":
                base = [x.removeprefix("domain:") for x in AI_STREAM_DOMAINS]
                domains = list(dict.fromkeys(base + custom_domains))
            else:
                domains = custom_domains
            if domains:
                rules.append({"domain_suffix": domains, "outbound": "socks5-out"})
    else:
        route["final"] = "direct"

    sb_cfg["outbounds"] = outbounds
    route["rules"] = rules


def save_socks5_routing(payload):
    enabled = bool(payload.get("enabled", False))
    mode = payload.get("mode", "all")
    if mode not in ("all", "ai_stream", "custom"):
        raise RuntimeError("不支持的路由模式")
    host = (payload.get("host") or "").strip()
    port = int(payload.get("port") or 1080)
    username = (payload.get("username") or "").strip()
    password = (payload.get("password") or "").strip()
    custom_domains = (payload.get("custom_domains") or "").strip()

    if enabled:
        if not host or not (1 <= port <= 65535):
            raise RuntimeError("启用家宽路由需要填写有效的 SOCKS5 地址和端口")

    s5 = {
        "enabled": enabled,
        "mode": mode,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "custom_domains": custom_domains,
    }
    shield = get_cn_shield_cfg()
    cfg = read_xray_cfg()
    _rebuild_xray_routing(cfg, shield, s5)
    save_xray_cfg(cfg)

    if os.path.exists(SB_CFG) or read_singbox_cfg().get("inbounds"):
        sb_cfg = read_singbox_cfg()
        _rebuild_singbox_routing(sb_cfg, shield, s5)
        save_singbox_cfg(sb_cfg)

    set_socks5_cfg(s5)
    return s5


def get_routing_state(cfg):
    shield = get_cn_shield_cfg()
    rules = cfg.get("routing", {}).get("rules", [])
    live_cn = any("geosite:cn" in (r.get("domain") or []) for r in rules)
    live_tel = any("domain:umeng.com" in (r.get("domain") or []) for r in rules)
    cust_doms, cust_ips = parse_custom_blocked(shield.get("custom_blocked", ""))
    strategy = shield.get("outbound_strategy", "UseIPv4")
    for ob in cfg.get("outbounds", []):
        if ob.get("tag") == "direct":
            strategy = ob.get("streamSettings", {}).get("sockopt", {}).get("domainStrategy", strategy)
            break
    shield["outbound_strategy"] = strategy
    shield["live_active"] = bool(live_cn or live_tel)
    shield["builtin_telemetry_count"] = len(CN_TELEMETRY_DOMAINS) + len(CN_DOH_DOMAINS)
    shield["custom_count"] = len(cust_doms) + len(cust_ips)
    return shield


def apply_routing_state(payload):
    cur = get_cn_shield_cfg()
    strategy = payload.get("outbound_strategy", cur.get("outbound_strategy", "UseIPv4"))
    if strategy not in ("UseIPv4", "UseIPv4v6", "UseIPv6v4", "AsIs"):
        raise RuntimeError("不支持的出站策略")
    shield = {
        "block_cn": bool(payload.get("block_cn", True)),
        "block_cn_ip": bool(payload.get("block_cn_ip", payload.get("block_cn", True))),
        "block_telemetry": bool(payload.get("block_telemetry", True)),
        "block_cn_doh": bool(payload.get("block_cn_doh", True)),
        "guard_disguise": bool(payload.get("guard_disguise", True)),
        "force_sniff": bool(payload.get("force_sniff", True)),
        "block_bt": bool(payload.get("block_bt", True)),
        "block_private": bool(payload.get("block_private", True)),
        "block_quic": bool(payload.get("block_quic", cur.get("block_quic", True))),
        "outbound_strategy": strategy,
        "custom_blocked": (payload.get("custom_blocked") if "custom_blocked" in payload else cur.get("custom_blocked", "")).strip(),
    }
    s5 = get_socks5_cfg()
    cfg = read_xray_cfg()
    _rebuild_xray_routing(cfg, shield, s5)
    save_xray_cfg(cfg)

    if os.path.exists(SB_CFG) or read_singbox_cfg().get("inbounds"):
        sb_cfg = read_singbox_cfg()
        _rebuild_singbox_routing(sb_cfg, shield, s5)
        save_singbox_cfg(sb_cfg)

    set_cn_shield_cfg(shield)
    sync_nftables()
    return shield


def ensure_shield_synced_on_boot():
    """Ensure top-priority CN & Anti-Telemetry shield + Parental Monitor config are synced at startup."""
    try:
        with DB_LOCK, db_conn() as conn:
            row_sh = conn.execute("SELECT v FROM kv_settings WHERE k='cn_shield'").fetchone()
            row_mon = conn.execute("SELECT v FROM kv_settings WHERE k='parental_monitor'").fetchone()
        need_apply = False
        if not row_mon:
            set_monitor_cfg({"enabled": True, "block_adult": False, "retention_days": 14})
            need_apply = True
        if not row_sh or need_apply:
            shield = get_cn_shield_cfg()
            if os.path.exists(XRAY_CFG):
                old_cfg = read_xray_cfg()
                for ob in old_cfg.get("outbounds", []):
                    if ob.get("tag") == "direct":
                        shield["outbound_strategy"] = ob.get("streamSettings", {}).get("sockopt", {}).get("domainStrategy", "UseIPv4")
                        break
            apply_routing_state(shield)
    except Exception as e:
        print(f"[WARN] Boot shield sync skipped: {e}", flush=True)


def _split_host_port(addr):
    s = (addr or "").strip()
    if s.startswith("[") and "]:" in s:
        h, _ = s[1:].split("]:", 1)
        return h
    if s.count(":") == 1:
        h, _ = s.rsplit(":", 1)
        return h
    return s.strip("[]")


def _read_new_lines(filepath, max_rotate_bytes=8_000_000):
    if not os.path.exists(filepath):
        return []
    try:
        st = os.stat(filepath)
    except Exception:
        return []
    ino, size = st.st_ino, st.st_size
    prev_ino, prev_off = AUDIT_CURSORS.get(filepath, (None, 0))
    if prev_ino != ino or size < prev_off:
        prev_off = max(0, size - 262144)
    lines = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(prev_off)
            chunk = f.read(524288)
            new_off = f.tell()
        if chunk:
            if not chunk.endswith("\n") and new_off < size:
                last_nl = chunk.rfind("\n")
                if last_nl != -1:
                    new_off = prev_off + len(chunk[: last_nl + 1].encode("utf-8", errors="ignore"))
                    chunk = chunk[: last_nl + 1]
            lines = chunk.splitlines()
        AUDIT_CURSORS[filepath] = (ino, new_off)
        if size > max_rotate_bytes and new_off >= size:
            with open(filepath, "r+", encoding="utf-8", errors="ignore") as tf:
                tf.truncate(0)
            AUDIT_CURSORS[filepath] = (ino, 0)
    except Exception:
        pass
    return lines


def _get_server_own_ips():
    ips = {"127.0.0.1", "::1"}
    try:
        ips.add(detect_public_ipv4())
    except Exception:
        pass
    try:
        _, _, _, v6 = detect_default_v6_iface_and_prefix()
        ips.add(v6.lower())
    except Exception:
        pass
    try:
        for ib in read_xray_cfg().get("inbounds", []):
            l = (ib.get("listen") or "").strip().lower()
            if l and l not in ("0.0.0.0", "::"):
                ips.add(l)
    except Exception:
        pass
    return ips


XRAY_SNIFF_RE = re.compile(
    r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\.\d+\s+\[Info\].*?sniffed domain:\s+([a-zA-Z0-9._-]+)"
)
XRAY_ACC_RE = re.compile(
    r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\.\d+\s+from\s+(?:(?:tcp|udp):)?(\S+)\s+accepted\s+(?:tcp|udp):(\S+)\s+\[([^\]]+?)\s*(?:>>|->)\s*([^\]]+?)\](?:\s+email:\s*(\S+))?"
)
SB_ACC_RE = re.compile(
    r"inbound/[^\[]+\[([^\]]+)\]:.*?(?:connection to|packet connection to)\s+(\S+)"
)


def ingest_access_logs(skip_own_ips=True):
    """Parse newly appended Xray & sing-box access/sniff logs into SQLite access_logs."""
    mon = get_monitor_cfg()
    if not mon.get("enabled", True):
        return 0

    with AUDIT_LOCK:
        own_ips = _get_server_own_ips() if skip_own_ips else set()

        for line in _read_new_lines(XRAY_ERROR_LOG):
            m = XRAY_SNIFF_RE.search(line)
            if m:
                try:
                    ep = int(time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")))
                except Exception:
                    ep = int(time.time())
                RECENT_SNIFFS.append([ep, m.group(2).strip().lower()])
        if len(RECENT_SNIFFS) > 400:
            del RECENT_SNIFFS[:-300]

        records = []

        for line in _read_new_lines(XRAY_ACCESS_LOG):
            m = XRAY_ACC_RE.search(line)
            if not m:
                continue
            ts_str, src_raw, dst_raw, in_tag, out_tag, email = m.groups()
            in_tag = in_tag.strip()
            out_tag = out_tag.strip()
            if in_tag == "api" or out_tag == "api":
                continue
            src_ip = _split_host_port(src_raw).lower()
            if src_ip in own_ips:
                continue
            try:
                ep = int(time.mktime(time.strptime(ts_str, "%Y/%m/%d %H:%M:%S")))
            except Exception:
                ep = int(time.time())
            dst_host = _split_host_port(dst_raw).lower()
            if not dst_host or dst_host in ("127.0.0.1", "::1"):
                continue

            is_ip = False
            try:
                ipaddress.ip_address(dst_host)
                is_ip = True
            except Exception:
                pass
            if is_ip:
                for idx in range(len(RECENT_SNIFFS) - 1, -1, -1):
                    s_ts, s_dom = RECENT_SNIFFS[idx]
                    if abs(ep - s_ts) <= 2:
                        dst_host = s_dom
                        RECENT_SNIFFS.pop(idx)
                        break

            client_name = (email or "").strip() or "主设备"
            action = "block" if out_tag in ("block", "reject") else out_tag
            records.append((ep, client_name, src_ip, in_tag, dst_host, action))

        for line in _read_new_lines(SB_ACCESS_LOG):
            m = SB_ACC_RE.search(line)
            if not m:
                continue
            in_tag, dst_raw = m.groups()
            if in_tag.startswith("ss-inner-"):
                continue
            dst_host = _split_host_port(dst_raw).lower()
            if not dst_host or dst_host in ("127.0.0.1", "::1"):
                continue
            ep = int(time.time())
            action = "block" if ("reject" in line or "block" in line) else "direct"
            records.append((ep, "主设备", "-", in_tag, dst_host, action))

        if not records:
            return 0

        inserted = 0
        with DB_LOCK, db_conn() as conn:
            for ep, client_name, src_ip, in_tag, dst_host, action in records:
                h, root, app_name, cat, risk, is_noise = classify_visited_host(dst_host)
                if not h:
                    continue
                t_disp = datetime.datetime.fromtimestamp(ep, tz=CN_TZ).strftime("%m-%d %H:%M:%S")
                prev = conn.execute(
                    "SELECT id, hits FROM access_logs WHERE client=? AND host=? AND action=? AND ts>=? ORDER BY id DESC LIMIT 1",
                    (client_name, h, action, ep - 60),
                ).fetchone()
                if prev:
                    conn.execute(
                        "UPDATE access_logs SET hits=?, ts=?, time_str=? WHERE id=?",
                        (int(prev["hits"]) + 1, ep, t_disp, prev["id"]),
                    )
                else:
                    conn.execute(
                        """INSERT INTO access_logs
                           (ts, time_str, client, src_ip, node_tag, host, root_domain, app_name, category, risk, is_noise, action, hits)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)""",
                        (ep, t_disp, client_name, src_ip, in_tag, h, root, app_name, cat, risk, is_noise, action),
                    )
                    inserted += 1

            keep_days = max(1, int(mon.get("retention_days", 14)))
            cutoff = int(time.time()) - keep_days * 86400
            conn.execute("DELETE FROM access_logs WHERE ts < ?", (cutoff,))
            cnt_row = conn.execute("SELECT COUNT(*) AS c FROM access_logs").fetchone()
            if cnt_row and cnt_row["c"] > 25000:
                conn.execute(
                    "DELETE FROM access_logs WHERE id IN (SELECT id FROM access_logs ORDER BY id ASC LIMIT ?)",
                    (cnt_row["c"] - 20000,),
                )
        return inserted


def audit_worker():
    while True:
        try:
            ingest_access_logs(skip_own_ips=True)
        except Exception:
            pass
        time.sleep(3)


def query_access_monitor(params):
    ingest_access_logs(skip_own_ips=True)
    mon = get_monitor_cfg()
    risk_filter = (params.get("risk") or "all").strip()
    dev_filter = (params.get("device") or "all").strip()
    q = (params.get("q") or "").strip().lower()
    hide_noise = (params.get("hide_noise") or "1") != "0"
    limit = min(300, max(20, int(params.get("limit") or 120)))

    now_cn = datetime.datetime.now(tz=CN_TZ)
    today_start = int(now_cn.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())

    where = []
    args = []
    if hide_noise:
        where.append("is_noise = 0")
    if risk_filter == "high":
        where.append("risk = 'high'")
    elif risk_filter == "warn":
        where.append("risk IN ('high', 'warn')")
    elif risk_filter == "blocked":
        where.append("action = 'block'")
    if dev_filter and dev_filter != "all":
        where.append("client = ?")
        args.append(dev_filter)
    if q:
        where.append("(host LIKE ? OR app_name LIKE ? OR category LIKE ? OR client LIKE ?)")
        like = f"%{q}%"
        args.extend([like, like, like, like])

    w_sql = ("WHERE " + " AND ".join(where)) if where else ""

    with DB_LOCK, db_conn() as conn:
        rows = conn.execute(
            f"SELECT id, ts, time_str, client, src_ip, node_tag, host, root_domain, app_name, category, risk, is_noise, action, hits "
            f"FROM access_logs {w_sql} ORDER BY ts DESC, id DESC LIMIT ?",
            args + [limit],
        ).fetchall()

        tot_today = conn.execute(
            "SELECT COALESCE(SUM(hits),0) FROM access_logs WHERE ts >= ? AND is_noise = 0", (today_start,)
        ).fetchone()[0]
        high_cnt = conn.execute(
            "SELECT COUNT(*) FROM access_logs WHERE risk = 'high'"
        ).fetchone()[0]
        warn_cnt = conn.execute(
            "SELECT COUNT(*) FROM access_logs WHERE risk = 'warn' AND is_noise = 0"
        ).fetchone()[0]
        blk_cnt = conn.execute(
            "SELECT COUNT(*) FROM access_logs WHERE action = 'block'"
        ).fetchone()[0]
        uniq_cnt = conn.execute(
            "SELECT COUNT(DISTINCT root_domain) FROM access_logs WHERE is_noise = 0"
        ).fetchone()[0]
        dev_rows = conn.execute(
            "SELECT DISTINCT client FROM access_logs ORDER BY client ASC"
        ).fetchall()

        top_rows = conn.execute(
            """SELECT root_domain, MAX(app_name) AS app_name, MAX(category) AS category,
                      MAX(risk) AS risk, SUM(hits) AS total_hits, MAX(time_str) AS last_seen
               FROM access_logs
               WHERE is_noise = 0 AND ts >= ?
               GROUP BY root_domain
               ORDER BY total_hits DESC LIMIT 10""",
            (int(time.time()) - 7 * 86400,),
        ).fetchall()

        cat_rows = conn.execute(
            """SELECT category, SUM(hits) AS total_hits
               FROM access_logs
               WHERE is_noise = 0 AND ts >= ?
               GROUP BY category
               ORDER BY total_hits DESC""",
            (int(time.time()) - 7 * 86400,),
        ).fetchall()

    return {
        "config": mon,
        "summary": {
            "today_hits": int(tot_today or 0),
            "high_risk": int(high_cnt or 0),
            "warn_risk": int(warn_cnt or 0),
            "blocked": int(blk_cnt or 0),
            "unique_sites": int(uniq_cnt or 0),
            "devices": [r["client"] for r in dev_rows],
        },
        "top_sites": [dict(r) for r in top_rows],
        "categories": [dict(r) for r in cat_rows],
        "logs": [dict(r) for r in rows],
    }


def save_monitor_settings(payload):
    cur = get_monitor_cfg()
    mon = {
        "enabled": bool(payload.get("enabled", cur.get("enabled", True))),
        "block_adult": bool(payload.get("block_adult", cur.get("block_adult", False))),
        "retention_days": max(1, min(90, int(payload.get("retention_days") or cur.get("retention_days", 14)))),
    }
    set_monitor_cfg(mon)
    apply_routing_state(get_cn_shield_cfg())
    return mon


def quick_block_visited_domain(domain):
    dom = (domain or "").strip().lower().strip("[]").rstrip(".")
    if not dom or "." not in dom:
        raise RuntimeError("无效的域名")
    root = _extract_root_domain(dom)
    shield = get_cn_shield_cfg()
    cust_doms, _ = parse_custom_blocked(shield.get("custom_blocked", ""))
    if root not in cust_doms and dom not in cust_doms:
        existing = (shield.get("custom_blocked") or "").strip()
        shield["custom_blocked"] = (existing + "\n" + root).strip() if existing else root
        apply_routing_state(shield)
    return root


def clear_access_logs():
    with AUDIT_LOCK:
        for fp in (XRAY_ACCESS_LOG, XRAY_ERROR_LOG, SB_ACCESS_LOG):
            if os.path.exists(fp):
                try:
                    with open(fp, "r+", encoding="utf-8", errors="ignore") as f:
                        f.truncate(0)
                    st = os.stat(fp)
                    AUDIT_CURSORS[fp] = (st.st_ino, 0)
                except Exception:
                    pass
    with DB_LOCK, db_conn() as conn:
        conn.execute("DELETE FROM access_logs")


def test_cn_shield_live():
    """Spin up temporary local proxy client against live node and test CN domains, telemetry SDKs, CN DoH & Google baseline."""
    cfg = read_xray_cfg()
    meta_map = get_meta_map()
    ib = next((x for x in cfg.get("inbounds", []) if x.get("streamSettings", {}).get("security") == "reality"), None)
    if not ib:
        raise RuntimeError("当前没有运行中的 Reality 节点可用于实测")

    tag = ib["tag"]
    rs = ib["streamSettings"]["realitySettings"]
    sni = rs["serverNames"][0]
    pub = meta_map.get(tag, {}).get("public_key") or read_node_info().get("REALITY_PUB", "")
    listen = ib["listen"]
    local_addr = "127.0.0.1" if listen in ("0.0.0.0", "::", "") else listen
    user0 = ib["settings"]["clients"][0]
    enc = meta_map.get(tag, {}).get("pq_enc") or "none"
    verify = meta_map.get(tag, {}).get("pq_verify") or ""

    reality_cli = {
        "serverName": sni,
        "fingerprint": "chrome",
        "publicKey": pub,
        "shortId": rs["shortIds"][0],
    }
    if verify:
        reality_cli["mldsa65Verify"] = verify

    tmp_cfg = "/tmp/quackui_shield_test.json"
    client_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10897, "protocol": "socks"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": local_addr,
                "port": ib["port"],
                "users": [{"id": user0["id"], "encryption": enc, "flow": user0.get("flow", "")}],
            }]},
            "streamSettings": {
                "network": ib.get("streamSettings", {}).get("network", "raw"),
                "security": "reality",
                "realitySettings": reality_cli,
            },
        }],
    }
    net = ib.get("streamSettings", {}).get("network", "raw")
    if net == "xhttp":
        client_cfg["outbounds"][0]["streamSettings"]["xhttpSettings"] = ib["streamSettings"].get("xhttpSettings", {})

    with open(tmp_cfg, "w", encoding="utf-8") as f:
        json.dump(client_cfg, f)

    targets = [
        ("cn_portal", "大陆门户与 .cn 域名 (www.baidu.com)", "https://www.baidu.com/", True),
        ("telemetry_umeng", "友盟/阿里遥测上报 (www.umeng.com)", "https://www.umeng.com/", True),
        ("telemetry_bugly", "腾讯 Bugly 崩溃上报 (bugly.qq.com)", "https://bugly.qq.com/", True),
        ("cn_doh", "国内加密 DoH 防绕过 (dns.alidns.com)", "https://dns.alidns.com/dns-query", True),
        ("global_ok", "海外正常流量对照 (Google 204)", "https://www.google.com/generate_204", False),
    ]

    items = []
    p = subprocess.Popen(["xray", "run", "-c", tmp_cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.2)
        for tid, label, url, expect_block in targets:
            code, out, _ = run_cmd([
                "curl", "-s", "--max-time", "4", "-x", "socks5h://127.0.0.1:10897",
                "-o", "/dev/null", "-w", "%{http_code}", url,
            ], timeout=6)
            http_code = (out or "").strip() or "000"
            if expect_block:
                passed = http_code == "000"
                detail = "已彻底阻断 (000)" if passed else f"未阻断 (HTTP {http_code})"
            else:
                passed = code == 0 and http_code in ("204", "200")
                detail = f"正常放行 (HTTP {http_code})" if passed else f"连接异常 (HTTP {http_code})"
            items.append({"id": tid, "label": label, "passed": passed, "detail": detail})
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except Exception:
            p.kill()
        if os.path.exists(tmp_cfg):
            os.remove(tmp_cfg)

    # Check Disguise Priority Guard
    guard_ok = False
    try:
        validate_disguise_domain("www.gov.cn")
    except RuntimeError:
        guard_ok = True
    items.insert(0, {
        "id": "disguise_guard",
        "label": "伪装层优先级防冲突保护 (禁止 .cn/大陆伪装)",
        "passed": guard_ok,
        "detail": "优先级拦截生效" if guard_ok else "未开启伪装防冲突保护",
    })

    passed_cnt = sum(1 for x in items if x["passed"])
    return {
        "ok": passed_cnt == len(items),
        "passed": passed_cnt,
        "total": len(items),
        "tag": tag,
        "items": items,
    }


def add_node(payload):
    remark = (payload.get("remark") or "").strip()[:40]
    protocol = (payload.get("protocol") or payload.get("mode") or "vless").strip().lower()
    transport = (payload.get("transport") or "raw").strip().lower()
    security = (payload.get("security") or "reality").strip().lower()
    listen_type = (payload.get("listen_type") or "ipv6").strip().lower()
    port = int(payload.get("port") or 8443)
    if not (1 <= port <= 65535):
        raise RuntimeError("端口范围必须在 1-65535")

    # Backward compatibility with v2.0.x mode names
    if protocol == "reality":
        protocol, transport, security = "vless", "raw", "reality"
    elif protocol in ("xhttp", "ws"):
        protocol, transport, security = "vless", protocol, "none"

    if protocol in ("anytls", "hysteria2", "tuic", "shadowtls"):
        if not os.path.exists("/usr/local/bin/sing-box"):
            raise RuntimeError("请先在「内核与设置」中点击一键安装 sing-box 内核")
        sb_cfg = read_singbox_cfg()
        existing_tags = {ib.get("tag") for ib in sb_cfg.get("inbounds", [])} | set(get_meta_map().keys())
        tag = f"sb-{protocol[:3]}-{secrets.token_hex(2)}"
        while tag in existing_tags:
            tag = f"sb-{protocol[:3]}-{secrets.token_hex(2)}"

        if listen_type == "ipv6":
            _, _, _, v6_addr = detect_default_v6_iface_and_prefix()
            listen = v6_addr
        elif listen_type == "ipv4":
            listen = "0.0.0.0"
        elif listen_type == "dual":
            listen = "::"
        else:
            listen = "127.0.0.1"

        sni = (payload.get("sni") or "www.bing.com").strip().lower()
        if not re.match(r"^[a-z0-9.-]{3,100}$", sni) or "." not in sni:
            raise RuntimeError("SNI 域名格式不正确")
        validate_disguise_domain(sni)
        pw = secrets.token_urlsafe(16)
        hop_range = (payload.get("hop_range") or "").strip()
        if hop_range and not re.match(r"^\d+-\d+$", hop_range):
            raise RuntimeError("端口跳跃范围格式应为 起始端口-结束端口，例如 20000-30000")

        stls_method = ""
        stls_ss_pw = ""
        if protocol == "shadowtls":
            inner_tag = f"ss-inner-{tag}"
            inner_port = 19000 + (secrets.randbelow(8000))
            used_ports = {ib.get("listen_port") for ib in sb_cfg.get("inbounds", [])}
            while inner_port in used_ports:
                inner_port += 1
            stls_method = "2022-blake3-aes-128-gcm"
            stls_ss_pw = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
            inner_ib = {
                "type": "shadowsocks", "tag": inner_tag, "listen": "127.0.0.1", "listen_port": inner_port,
                "method": stls_method, "password": stls_ss_pw,
            }
            ib = {
                "type": "shadowtls", "tag": tag, "listen": listen, "listen_port": port,
                "version": 3, "users": [{"name": "quack", "password": pw}],
                "handshake": {"server": sni, "server_port": 443},
                "strict_mode": True, "detour": inner_tag,
            }
            sb_cfg["inbounds"].append(inner_ib)
        else:
            crt, key = ensure_self_signed_cert(tag, sni)
            if protocol == "anytls":
                ib = {
                    "type": "anytls", "tag": tag, "listen": listen, "listen_port": port,
                    "users": [{"name": "quack", "password": pw}],
                    "padding_scheme": [
                        "stop=8", "0=30-30", "1=100-400",
                        "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
                        "3=9-9,500-1000", "4=500-1000", "5=500-1000", "6=500-1000", "7=500-1000"
                    ],
                    "tls": {"enabled": True, "server_name": sni, "certificate_path": crt, "key_path": key},
                }
            elif protocol == "hysteria2":
                ib = {
                    "type": "hysteria2", "tag": tag, "listen": listen, "listen_port": port,
                    "users": [{"name": "quack", "password": pw}],
                    "masquerade": f"https://{sni}",
                    "tls": {"enabled": True, "server_name": sni, "certificate_path": crt, "key_path": key},
                }
                if payload.get("hy2_obfs"):
                    ib["obfs"] = {"type": "salamander", "password": secrets.token_urlsafe(12)}
            else:  # tuic
                _, uuid, _ = run_cmd(["xray", "uuid"])
                uuid = uuid or str(secrets.token_hex(16))
                ib = {
                    "type": "tuic", "tag": tag, "listen": listen, "listen_port": port,
                    "users": [{"name": "quack", "uuid": uuid, "password": pw}],
                    "congestion_control": "bbr",
                    "tls": {"enabled": True, "server_name": sni, "alpn": ["h3"], "certificate_path": crt, "key_path": key},
                }

        sb_cfg["inbounds"].append(ib)
        _rebuild_singbox_routing(sb_cfg, get_cn_shield_cfg(), get_socks5_cfg())
        save_singbox_cfg(sb_cfg)
        set_meta(
            tag,
            remark=remark or f"QuackUI-{protocol.upper()}-{port}",
            public_key="",
            enabled=1,
            disabled_json="",
            engine="sing-box",
            hop_range=hop_range if protocol == "hysteria2" else "",
            pq_enc=stls_method,
            pq_verify=stls_ss_pw,
        )
        sync_nftables()
        return tag

    if protocol not in ("vless", "vmess", "trojan", "shadowsocks"):
        raise RuntimeError("不支持的协议")
    if transport not in ("raw", "ws", "xhttp", "grpc"):
        raise RuntimeError("不支持的传输方式，请选择 raw / ws / xhttp / grpc")
    if security not in ("none", "reality", "tls"):
        raise RuntimeError("不支持的安全层，请选择 none / reality / tls")
    if protocol == "vmess" and security == "reality":
        raise RuntimeError("VMess 不支持 Reality，请选择 None（配合反代/CDN）或切换协议为 VLESS")
    if protocol == "shadowsocks":
        transport, security = "raw", "none"

    cfg = read_xray_cfg()
    existing_tags = {ib.get("tag") for ib in cfg.get("inbounds", [])} | set(get_meta_map().keys())
    tag = f"{protocol[:2]}-{secrets.token_hex(3)}"
    while tag in existing_tags:
        tag = f"{protocol[:2]}-{secrets.token_hex(3)}"

    custom_listen = (payload.get("listen_addr") or "").strip()
    if custom_listen:
        ipaddress.ip_address(custom_listen)
        listen = custom_listen
    elif listen_type == "ipv6":
        _, _, _, v6_addr = detect_default_v6_iface_and_prefix()
        listen = v6_addr
    elif listen_type == "ipv4":
        listen = "0.0.0.0"
    elif listen_type == "dual":
        listen = "::"
    else:
        listen = "127.0.0.1"

    for ib in cfg.get("inbounds", []):
        if ib.get("port") == port and ib.get("listen") in (listen, "::", "0.0.0.0"):
            raise RuntimeError(f"端口 {port} 已被节点 {ib.get('tag')} 占用，请更换端口")

    pub = ""
    pq_client_enc = ""
    pq_verify = ""
    pq_enc_mode = (payload.get("pq_enc") or "none").strip().lower()
    if protocol in ("vless", "vmess"):
        code, uuid, err = run_cmd(["xray", "uuid"])
        if code != 0 or not uuid:
            raise RuntimeError(f"生成 UUID 失败: {err}")
        if protocol == "vless":
            client = {"id": uuid}
            if transport == "raw" and security == "reality":
                client["flow"] = "xtls-rprx-vision"
            dec_val = "none"
            if pq_enc_mode in ("mlkem768", "x25519"):
                dec_val, pq_client_enc = generate_vlessenc(pq_enc_mode)
            settings = {"clients": [client], "decryption": dec_val}
        else:
            settings = {"clients": [{"id": uuid}]}
    elif protocol == "trojan":
        pw = secrets.token_urlsafe(16)
        settings = {"clients": [{"password": pw}]}
    else:  # shadowsocks
        method = (payload.get("ss_method") or "2022-blake3-aes-128-gcm").strip()
        if method not in (
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
        ):
            raise RuntimeError("不支持的 Shadowsocks 加密方式")
        if method == "2022-blake3-aes-128-gcm":
            ss_pw = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        elif method == "2022-blake3-aes-256-gcm":
            ss_pw = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        else:
            ss_pw = secrets.token_urlsafe(18)
        settings = {"method": method, "password": ss_pw, "network": "tcp,udp"}

    stream = {"network": transport}
    if transport == "ws":
        p = (payload.get("path") or f"/{secrets.token_hex(6)}").strip()
        stream["wsSettings"] = {"path": p if p.startswith("/") else "/" + p}
    elif transport == "xhttp":
        p = (payload.get("path") or f"/{secrets.token_hex(6)}").strip()
        xmode = (payload.get("xhttp_mode") or "auto").strip().lower()
        if xmode not in ("auto", "packet-up", "stream-up", "stream-one"):
            xmode = "auto"
        stream["xhttpSettings"] = {"path": p if p.startswith("/") else "/" + p, "mode": xmode, "xPaddingBytes": "100-1000"}
    elif transport == "grpc":
        svc = (payload.get("path") or f"svc-{secrets.token_hex(4)}").strip().lstrip("/")
        stream["grpcSettings"] = {"serviceName": svc}

    if security == "reality":
        sni = (payload.get("sni") or "www.berkeley.edu").strip().lower()
        if not re.match(r"^[a-z0-9.-]{3,100}$", sni) or "." not in sni:
            raise RuntimeError("SNI 域名格式不正确")
        validate_disguise_domain(sni)
        priv, pub = generate_x25519()
        sid = secrets.token_hex(8)
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "show": False,
            "target": f"{sni}:443",
            "xver": 0,
            "serverNames": [sni],
            "privateKey": priv,
            "shortIds": [sid],
            "maxTimeDiff": 180000,
        }
        if payload.get("pq_mldsa65"):
            mld_seed, pq_verify = generate_mldsa65()
            stream["realitySettings"]["mldsa65Seed"] = mld_seed
    elif security == "tls":
        sni = (payload.get("sni") or "").strip().lower()
        if sni:
            validate_disguise_domain(sni)
        cert_file = (payload.get("cert_file") or "/etc/nginx/cert/fullchain.pem").strip()
        key_file = (payload.get("key_file") or "/etc/nginx/cert/key.pem").strip()
        if not (os.path.exists(cert_file) and os.path.exists(key_file)):
            raise RuntimeError(f"未找到 TLS 证书文件 ({cert_file})，若通过 Nginx/CDN 终结 TLS 请把安全层设为 None")
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": sni,
            "certificates": [{"certificateFile": cert_file, "keyFile": key_file}],
        }
    else:
        stream["security"] = "none"

    spider_x = ""
    if security == "reality":
        spider_x = (payload.get("spider_x") or f"/assets/{secrets.token_hex(2)}/").strip()
        if not spider_x.startswith("/"):
            spider_x = "/" + spider_x

    ib = {
        "tag": tag,
        "listen": listen,
        "port": port,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream,
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
    }

    cfg["inbounds"].append(ib)
    _rebuild_xray_routing(cfg, get_cn_shield_cfg(), get_socks5_cfg())
    save_xray_cfg(cfg)
    default_remark = f"QuackUI-{protocol.upper()}-{security if security != 'none' else transport}-{port}"
    set_meta(tag, remark=remark or default_remark, public_key=pub, enabled=1, disabled_json="", engine="xray", pq_enc=pq_client_enc, pq_verify=pq_verify, spider_x=spider_x)
    sync_nftables()
    return tag


def toggle_node(tag):
    meta_map = get_meta_map()
    meta = meta_map.get(tag, {})
    if meta.get("engine") == "sing-box":
        sb_cfg = read_singbox_cfg()
        inbounds = sb_cfg.get("inbounds", [])
        idx = next((i for i, ib in enumerate(inbounds) if ib.get("tag") == tag), None)
        if idx is not None:
            ib = inbounds.pop(idx)
            paired = [x for x in inbounds if x.get("tag") == f"ss-inner-{tag}"]
            if paired:
                inbounds.remove(paired[0])
            save_singbox_cfg(sb_cfg)
            bundle = {"main": ib, "inner": paired[0] if paired else None}
            set_meta(tag, enabled=0, disabled_json=json.dumps(bundle, ensure_ascii=False))
            sync_nftables()
            return False
        if not meta.get("disabled_json"):
            raise RuntimeError("找不到该节点配置")
        loaded = json.loads(meta["disabled_json"])
        if isinstance(loaded, dict) and "main" in loaded:
            if loaded.get("inner"):
                inbounds.append(loaded["inner"])
            inbounds.append(loaded["main"])
        else:
            inbounds.append(loaded)
        save_singbox_cfg(sb_cfg)
        set_meta(tag, enabled=1, disabled_json="")
        sync_nftables()
        return True

    cfg = read_xray_cfg()
    inbounds = cfg.get("inbounds", [])
    idx = next((i for i, ib in enumerate(inbounds) if ib.get("tag") == tag), None)

    if idx is not None:
        ib = inbounds.pop(idx)
        save_xray_cfg(cfg)
        set_meta(tag, enabled=0, disabled_json=json.dumps(ib, ensure_ascii=False))
        sync_nftables()
        return False
    else:
        if not meta or not meta.get("disabled_json"):
            raise RuntimeError("找不到该节点的配置")
        ib = json.loads(meta["disabled_json"])
        inbounds.append(ib)
        save_xray_cfg(cfg)
        set_meta(tag, enabled=1, disabled_json="")
        sync_nftables()
        return True


def delete_node(tag):
    if tag == "api":
        raise RuntimeError("不能删除内部 API 入站")
    meta = get_meta_map().get(tag, {})
    if meta.get("engine") == "sing-box":
        sb_cfg = read_singbox_cfg()
        sb_cfg["inbounds"] = [ib for ib in sb_cfg.get("inbounds", []) if ib.get("tag") not in (tag, f"ss-inner-{tag}")]
        save_singbox_cfg(sb_cfg)
        for ext in (".crt", ".key"):
            p = os.path.join(CERT_DIR, f"{tag}{ext}")
            if os.path.exists(p):
                os.remove(p)
        del_meta(tag)
        sync_nftables()
        return

    cfg = read_xray_cfg()
    cfg["inbounds"] = [ib for ib in cfg.get("inbounds", []) if ib.get("tag") != tag]
    save_xray_cfg(cfg)
    del_meta(tag)
    sync_nftables()


def rotate_ipv6_for_node(tag):
    iface, prefix, plen, base_addr = detect_default_v6_iface_and_prefix()
    g = [secrets.token_hex(2) for _ in range(4)]
    new_v6 = f"{prefix}:{g[0]}:{g[1]}:{g[2]}:{g[3]}"

    code, _, err = run_cmd(["ip", "-6", "addr", "add", f"{new_v6}/{plen}", "dev", iface])
    if code != 0 and "File exists" not in err:
        raise RuntimeError(f"添加 IPv6 地址失败: {err}")

    with open(CUSTOM_V6_IFACE, "w", encoding="utf-8") as f:
        f.write(
            "# Managed by QuackUI\n"
            f"iface {iface} inet6 static\n"
            f"    up ip -6 addr add {new_v6}/{plen} dev {iface} || true\n"
        )

    meta = get_meta_map().get(tag, {})
    old_v6 = ""
    if meta.get("engine") == "sing-box":
        sb_cfg = read_singbox_cfg()
        ib = next((x for x in sb_cfg.get("inbounds", []) if x.get("tag") == tag), None)
        if not ib:
            raise RuntimeError("未找到运行中的 sing-box 节点")
        old_v6 = ib.get("listen", "")
        ib["listen"] = new_v6
        save_singbox_cfg(sb_cfg)
    else:
        cfg = read_xray_cfg()
        ib = next((x for x in cfg.get("inbounds", []) if x.get("tag") == tag), None)
        if not ib:
            raise RuntimeError("未找到运行中的 Xray 节点")
        old_v6 = ib["listen"]
        ib["listen"] = new_v6
        save_xray_cfg(cfg)

    all_listens = {x.get("listen") for x in read_xray_cfg().get("inbounds", [])} | {
        x.get("listen") for x in read_singbox_cfg().get("inbounds", [])
    }
    if old_v6 != base_addr and old_v6 != new_v6 and ":" in old_v6 and old_v6 != "::":
        if old_v6 not in all_listens:
            run_cmd(["ip", "-6", "addr", "del", f"{old_v6}/{plen}", "dev", iface])

    if tag == "reality-in":
        info = read_node_info()
        info["REALITY_V6"] = new_v6
        write_node_info(info)
    sync_nftables()
    return new_v6


def update_sni_for_node(tag, new_sni):
    new_sni = new_sni.strip().lower()
    if not re.match(r"^[a-z0-9.-]{3,100}$", new_sni) or "." not in new_sni:
        raise RuntimeError("SNI 域名格式不正确")
    validate_disguise_domain(new_sni)
    code, out, _ = run_cmd(
        ["curl", "-sS", "--max-time", "5", "--tlsv1.3", "--http2", "-o", "/dev/null", "-w", "%{http_code}", f"https://{new_sni}/"],
        timeout=7,
    )
    if code != 0 or out not in ("200", "301", "302", "307", "308"):
        raise RuntimeError(f"目标站点 {new_sni} 未通过 TLS 1.3 + HTTP/2 检测 (HTTP {out or 'ERR'})")

    cfg = read_xray_cfg()
    ib = next((x for x in cfg.get("inbounds", []) if x.get("tag") == tag), None)
    if not ib or ib.get("streamSettings", {}).get("security") != "reality":
        raise RuntimeError("该节点不是运行中的 Reality 节点")
    rs = ib["streamSettings"]["realitySettings"]
    rs["target"] = f"{new_sni}:443"
    rs["serverNames"] = [new_sni]
    save_xray_cfg(cfg)

    if tag == "reality-in":
        info = read_node_info()
        info["REALITY_SNI"] = new_sni
        write_node_info(info)
    return new_sni


def rotate_cred_for_node(tag):
    meta = get_meta_map().get(tag, {})
    if meta.get("engine") == "sing-box":
        sb_cfg = read_singbox_cfg()
        ib = next((x for x in sb_cfg.get("inbounds", []) if x.get("tag") == tag), None)
        if not ib:
            raise RuntimeError("未找到运行中的 sing-box 节点")
        new_pw = secrets.token_urlsafe(16)
        ib["users"][0]["password"] = new_pw
        if ib.get("type") == "tuic":
            _, new_uuid, _ = run_cmd(["xray", "uuid"])
            if new_uuid:
                ib["users"][0]["uuid"] = new_uuid
        save_singbox_cfg(sb_cfg)
        return new_pw, ""

    cfg = read_xray_cfg()
    ib = next((x for x in cfg.get("inbounds", []) if x.get("tag") == tag), None)
    if not ib:
        raise RuntimeError("未找到运行中的目标节点")
    proto = ib.get("protocol", "vless")
    new_sid = secrets.token_hex(8)
    new_id = ""

    if proto in ("vless", "vmess"):
        code, new_uuid, err = run_cmd(["xray", "uuid"])
        if code != 0 or not new_uuid:
            raise RuntimeError(f"生成 UUID 失败: {err}")
        ib["settings"]["clients"][0]["id"] = new_uuid
        new_id = new_uuid
    elif proto == "trojan":
        new_id = secrets.token_urlsafe(16)
        ib["settings"]["clients"][0]["password"] = new_id
    elif proto == "shadowsocks":
        method = ib["settings"].get("method", "")
        if method == "2022-blake3-aes-128-gcm":
            new_id = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        elif method == "2022-blake3-aes-256-gcm":
            new_id = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        else:
            new_id = secrets.token_urlsafe(18)
        ib["settings"]["password"] = new_id

    if ib.get("streamSettings", {}).get("security") == "reality":
        ib["streamSettings"]["realitySettings"]["shortIds"] = [new_sid]
    save_xray_cfg(cfg)

    if tag == "reality-in":
        info = read_node_info()
        info["REALITY_UUID"] = new_id
        info["REALITY_SID"] = new_sid
        write_node_info(info)
    return new_id, new_sid


def rename_node(tag, new_remark):
    new_remark = (new_remark or "").strip()[:40]
    if not new_remark:
        raise RuntimeError("备注名称不能为空")
    set_meta(tag, remark=new_remark)
    return new_remark


def set_node_limits(tag, quota_gb, expire_date):
    q = max(0.0, float(quota_gb or 0))
    exp = (expire_date or "").strip()
    if exp and not re.match(r"^\d{4}-\d{2}-\d{2}$", exp):
        raise RuntimeError("到期日期格式应为 YYYY-MM-DD")
    set_meta(tag, quota_gb=q, expire_date=exp)


def reset_node_traffic(tag):
    with DB_LOCK, db_conn() as conn:
        conn.execute("DELETE FROM daily_traffic WHERE tag=?", (tag,))


def add_node_client(tag, name):
    name = re.sub(r"[^a-zA-Z0-9._-]", "", (name or "").strip())[:24] or f"dev-{secrets.token_hex(2)}"
    meta = get_meta_map().get(tag, {})
    if meta.get("engine") == "sing-box":
        sb_cfg = read_singbox_cfg()
        ib = next((x for x in sb_cfg.get("inbounds", []) if x.get("tag") == tag), None)
        if not ib:
            raise RuntimeError("未找到运行中的 sing-box 节点")
        pw = secrets.token_urlsafe(14)
        u = {"name": name, "password": pw}
        if ib.get("type") == "tuic":
            _, uuid, _ = run_cmd(["xray", "uuid"])
            u["uuid"] = uuid or str(secrets.token_hex(16))
        ib.setdefault("users", []).append(u)
        save_singbox_cfg(sb_cfg)
        return name

    cfg = read_xray_cfg()
    ib = next((x for x in cfg.get("inbounds", []) if x.get("tag") == tag), None)
    if not ib:
        raise RuntimeError("未找到运行中的 Xray 节点")
    proto = ib.get("protocol", "vless")
    if proto == "shadowsocks":
        raise RuntimeError("Shadowsocks 单端口模式不支持多子用户，请新建节点")
    clients = ib["settings"].setdefault("clients", [])
    if proto in ("vless", "vmess"):
        code, uuid, err = run_cmd(["xray", "uuid"])
        if code != 0 or not uuid:
            raise RuntimeError(f"生成 UUID 失败: {err}")
        c = {"id": uuid, "email": name}
        if proto == "vless" and ib.get("streamSettings", {}).get("network") == "raw" and ib.get("streamSettings", {}).get("security") == "reality":
            c["flow"] = "xtls-rprx-vision"
        clients.append(c)
    elif proto == "trojan":
        clients.append({"password": secrets.token_urlsafe(14), "email": name})
    save_xray_cfg(cfg)
    return name


def del_node_client(tag, index):
    idx = int(index)
    meta = get_meta_map().get(tag, {})
    if meta.get("engine") == "sing-box":
        sb_cfg = read_singbox_cfg()
        ib = next((x for x in sb_cfg.get("inbounds", []) if x.get("tag") == tag), None)
        if not ib:
            raise RuntimeError("未找到节点")
        users = ib.get("users", [])
        if len(users) <= 1:
            raise RuntimeError("每个节点至少保留 1 个用户")
        if not (0 <= idx < len(users)):
            raise RuntimeError("用户索引无效")
        users.pop(idx)
        save_singbox_cfg(sb_cfg)
        return

    cfg = read_xray_cfg()
    ib = next((x for x in cfg.get("inbounds", []) if x.get("tag") == tag), None)
    if not ib:
        raise RuntimeError("未找到节点")
    clients = ib.get("settings", {}).get("clients", [])
    if len(clients) <= 1:
        raise RuntimeError("每个节点至少保留 1 个用户")
    if not (0 <= idx < len(clients)):
        raise RuntimeError("用户索引无效")
    clients.pop(idx)
    save_xray_cfg(cfg)


def build_subscription_bundle():
    cfg = read_xray_cfg()
    tr = get_traffic_summary()
    nodes = [n for n in list_all_nodes(cfg, tr["by_tag"]) if n["enabled"] and n.get("uri")]
    uris = [n["uri"] for n in nodes]
    b64 = base64.b64encode("\n".join(uris).encode("utf-8")).decode("ascii")
    clash_proxies = "\n".join(n["clash_yaml"] for n in nodes if n.get("clash_yaml"))
    clash_names = "\n".join(f"      - {n['remark']}" for n in nodes if n.get("clash_yaml"))
    shield = get_cn_shield_cfg()
    clash_rules = ["rules:"]
    if shield.get("block_telemetry", True):
        for td in ("umeng.com", "umengcloud.com", "bugly.qq.com", "beacon.qq.com", "trace.qq.com",
                   "tpns.tencent.com", "sensorsdata.cn", "shuzilm.cn", "jpush.cn", "jiguang.cn",
                   "getui.com", "igexin.com", "talkingdata.com", "growingio.com", "mistat.xiaomi.com",
                   "hm.baidu.com", "mmstat.com"):
            clash_rules.append(f"  - DOMAIN-SUFFIX,{td},REJECT")
        clash_rules.append("  - DOMAIN-KEYWORD,httpdns.,REJECT")
    if shield.get("block_cn_doh", True):
        for dd in ("dns.alidns.com", "doh.pub", "dot.pub", "doh.360.cn"):
            clash_rules.append(f"  - DOMAIN-SUFFIX,{dd},REJECT")
    cust_doms, cust_ips = parse_custom_blocked(shield.get("custom_blocked", ""))
    for cd in cust_doms:
        clash_rules.append(f"  - DOMAIN-SUFFIX,{cd},REJECT")
    for ci in cust_ips:
        rule_k = "IP-CIDR6" if ":" in ci else "IP-CIDR"
        clash_rules.append(f"  - {rule_k},{ci},REJECT,no-resolve")
    clash_rules += [
        "  - GEOSITE,cn,DIRECT",
        "  - GEOIP,CN,DIRECT,no-resolve",
        "  - MATCH,QuackUI-Auto",
    ]
    clash_full = (
        "proxies:\n" + clash_proxies + "\n\n"
        "proxy-groups:\n"
        "  - name: QuackUI-Auto\n"
        "    type: url-test\n"
        "    url: https://www.gstatic.com/generate_204\n"
        "    interval: 300\n"
        "    proxies:\n" + clash_names + "\n\n"
        + "\n".join(clash_rules) + "\n"
    )
    return {"count": len(uris), "raw_uris": "\n".join(uris), "base64": b64, "clash_yaml": clash_full}


def get_raw_config(engine):
    if engine == "singbox":
        return json.dumps(read_singbox_cfg(), indent=2, ensure_ascii=False)
    return json.dumps(read_xray_cfg(), indent=2, ensure_ascii=False)


def save_raw_config(engine, text):
    try:
        parsed = json.loads(text)
    except Exception as e:
        raise RuntimeError(f"JSON 语法错误: {e}")
    shield = get_cn_shield_cfg()
    if engine == "singbox":
        for ib in parsed.get("inbounds", []):
            for cand in (
                ib.get("handshake", {}).get("server", ""),
                ib.get("masquerade", ""),
                ib.get("tls", {}).get("server_name", ""),
            ):
                if cand:
                    validate_disguise_domain(cand, shield)
        save_singbox_cfg(parsed)
    else:
        for ib in parsed.get("inbounds", []):
            ss = ib.get("streamSettings", {})
            rs = ss.get("realitySettings", {})
            cands = list(rs.get("serverNames", [])) + [rs.get("target", ""), ss.get("tlsSettings", {}).get("serverName", "")]
            for cand in cands:
                if cand:
                    validate_disguise_domain(cand, shield)
        save_xray_cfg(parsed)
    sync_nftables()


def gfw_tcp_probe(target_ip, port):
    """Use Globalping open probe network to test TCP port reachability from China (CN) vs US."""
    try:
        target_norm = str(ipaddress.ip_address(target_ip))
    except Exception:
        return {"status": "unknown", "summary": "无效的目标 IP", "cn_probes": [], "us_probes": []}

    body = json.dumps({
        "type": "mtr",
        "target": target_norm,
        "locations": [{"country": "CN", "limit": 4}, {"country": "US", "limit": 2}],
        "measurementOptions": {"protocol": "TCP", "port": int(port), "packets": 2},
    }).encode("utf-8")
    try:
        req = urllib.request.Request(
            "https://api.globalping.io/v1/measurements",
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": f"QuackUI/{VERSION}"},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            mid = json.loads(r.read().decode("utf-8")).get("id")
        if not mid:
            return {"status": "unknown", "summary": "探针创建失败", "cn_probes": [], "us_probes": []}

        res_data = None
        for _ in range(14):
            time.sleep(1.5)
            with urllib.request.urlopen(f"https://api.globalping.io/v1/measurements/{mid}", timeout=10) as r:
                d = json.loads(r.read().decode("utf-8"))
            if d.get("status") == "finished":
                res_data = d
                break
        if not res_data:
            return {"status": "unknown", "summary": "探针响应超时", "cn_probes": [], "us_probes": []}

        cn_probes, us_probes = [], []
        for item in res_data.get("results", []):
            pr = item.get("probe", {})
            hops = item.get("result", {}).get("hops", [])
            reached = False
            avg_ms = None
            for h in hops:
                addr = h.get("resolvedAddress") or ""
                try:
                    if addr and str(ipaddress.ip_address(addr)) == target_norm and h.get("stats", {}).get("rcv", 0) > 0:
                        reached = True
                        avg_ms = round(float(h["stats"].get("avg", 0)), 1)
                        break
                except Exception:
                    pass
            entry = {
                "city": pr.get("city") or pr.get("country") or "Unknown",
                "network": (pr.get("network") or "")[:36],
                "reached": reached,
                "avg_ms": avg_ms,
            }
            if pr.get("country") == "CN":
                cn_probes.append(entry)
            else:
                us_probes.append(entry)

        cn_ok = sum(1 for x in cn_probes if x["reached"])
        cn_tot = len(cn_probes)
        if cn_tot == 0:
            status, summary = "unknown", "暂无可用的中国大陆探针"
        elif cn_ok == cn_tot:
            status, summary = "ok", f"未检测到 GFW 阻断（中国大陆 {cn_ok}/{cn_tot} 节点 TCP:{port} 正常可达）"
        elif cn_ok > 0:
            status, summary = "warn", f"部分地区受限或丢包（中国大陆 {cn_ok}/{cn_tot} 节点 TCP:{port} 可达）"
        else:
            status, summary = "blocked", f"疑似被 GFW 阻断（中国大陆 0/{cn_tot} 节点可达 TCP:{port}，建议更换 IPv6 地址或端口）"

        return {
            "status": status,
            "summary": summary,
            "target": f"{target_norm}:{port}",
            "cn_ok": cn_ok,
            "cn_total": cn_tot,
            "cn_probes": cn_probes,
            "us_probes": us_probes,
        }
    except Exception as e:
        return {"status": "unknown", "summary": f"探针暂不可用: {str(e)[:80]}", "cn_probes": [], "us_probes": []}


def self_check_node(tag="reality-in", include_gfw=True):
    """5-dimension node health check: proxy E2E, outbound IP, SNI health, CN block rule, GFW TCP probe."""
    cfg = read_xray_cfg()
    meta_map = get_meta_map()
    ib = next((x for x in cfg.get("inbounds", []) if x.get("tag") == tag), None)
    if not ib:
        ib = next((x for x in cfg.get("inbounds", []) if x.get("streamSettings", {}).get("security") == "reality"), None)
    if not ib:
        raise RuntimeError("没有可自检的 Reality 节点")
    tag = ib["tag"]
    rs = ib["streamSettings"]["realitySettings"]
    sni = rs["serverNames"][0]
    pub = meta_map.get(tag, {}).get("public_key") or read_node_info().get("REALITY_PUB", "")
    listen = ib["listen"]
    probe_ip = detect_public_ipv4() if listen in ("0.0.0.0", "::", "") else listen
    local_addr = "127.0.0.1" if listen in ("0.0.0.0", "::", "") else listen

    # 1. Start GFW probe in background thread while running local E2E checks in parallel
    gfw_holder = {}
    t_gfw = None
    if include_gfw:
        def _run_gfw():
            gfw_holder["res"] = gfw_tcp_probe(probe_ip, ib["port"])
        t_gfw = threading.Thread(target=_run_gfw, daemon=True)
        t_gfw.start()

    # 2. SNI health check (TLS 1.3 + HTTP/2)
    sc, sout, _ = run_cmd([
        "curl", "-sS", "--max-time", "5", "--tlsv1.3", "--http2",
        "-o", "/dev/null", "-w", "%{http_code} %{time_appconnect}", f"https://{sni}/"
    ], timeout=7)
    s_parts = sout.split()
    sni_code = s_parts[0] if s_parts else "000"
    sni_ms = int(float(s_parts[1]) * 1000) if len(s_parts) > 1 else 0
    sni_ok = sc == 0 and sni_code in ("200", "301", "302", "307", "308")

    # 3. Local Xray E2E check: Google 204 + Outbound IP + CN block rule check
    tmp_cfg = "/tmp/quackui_selfcheck.json"
    client_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10899, "protocol": "socks"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": local_addr,
                "port": ib["port"],
                "users": [{"id": ib["settings"]["clients"][0]["id"], "encryption": "none", "flow": "xtls-rprx-vision"}]
            }]},
            "streamSettings": {
                "network": "raw",
                "security": "reality",
                "realitySettings": {
                    "serverName": sni,
                    "fingerprint": "chrome",
                    "publicKey": pub,
                    "shortId": rs["shortIds"][0],
                }
            }
        }]
    }
    with open(tmp_cfg, "w", encoding="utf-8") as f:
        json.dump(client_cfg, f)
    p = subprocess.Popen(["xray", "run", "-c", tmp_cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        c1, g_out, _ = run_cmd([
            "curl", "-s", "--max-time", "8", "-x", "socks5h://127.0.0.1:10899",
            "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "https://www.google.com/generate_204"
        ], timeout=10)
        _, ip_out, _ = run_cmd([
            "curl", "-s", "--max-time", "6", "-x", "socks5h://127.0.0.1:10899", "https://ifconfig.co"
        ], timeout=8)
        _, cn_out, _ = run_cmd([
            "curl", "-s", "--max-time", "4", "-x", "socks5h://127.0.0.1:10899",
            "-o", "/dev/null", "-w", "%{http_code}", "https://www.baidu.com/"
        ], timeout=6)
        parts = g_out.split()
        code_str = parts[0] if parts else "000"
        ms = int(float(parts[1]) * 1000) if len(parts) > 1 else 0
        proxy_ok = c1 == 0 and code_str == "204"
        out_ip = ip_out.strip() or "-"
        out_is_v4 = "." in out_ip and ":" not in out_ip
        cn_blocked = cn_out.strip() in ("", "000")
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except Exception:
            p.kill()
        if os.path.exists(tmp_cfg):
            os.remove(tmp_cfg)

    if t_gfw:
        t_gfw.join(timeout=24)
    gfw_res = gfw_holder.get("res", {"status": "unknown", "summary": "未执行 GFW 检测", "cn_probes": [], "us_probes": []})

    return {
        "ok": proxy_ok and gfw_res.get("status") != "blocked",
        "tag": tag,
        "proxy": {"ok": proxy_ok, "http_code": code_str, "latency_ms": ms},
        "outbound": {"ip": out_ip, "is_v4": out_is_v4},
        "sni": {"domain": sni, "ok": sni_ok, "http_code": sni_code, "handshake_ms": sni_ms},
        "cn_block": {"blocked": cn_blocked, "http_code": cn_out.strip() or "000"},
        "gfw": gfw_res,
        "is_v6": ":" in probe_ip,
    }


def get_xray_version():
    _, out, _ = run_cmd(["xray", "version"], timeout=3)
    if out:
        parts = out.splitlines()[0].split()
        if len(parts) >= 2:
            return parts[1]
    return "-"


def fetch_xray_releases(force=False):
    """Fetch recent Xray-core releases from GitHub API with 10-minute cache."""
    now = time.time()
    if not force and RELEASES_CACHE["items"] and (now - RELEASES_CACHE["ts"] < 600):
        return RELEASES_CACHE["items"]
    req = urllib.request.Request(
        "https://api.github.com/repos/XTLS/Xray-core/releases?per_page=20",
        headers={"User-Agent": f"QuackUI/{VERSION}", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    items = []
    for r in raw:
        tag = r.get("tag_name", "")
        if not tag:
            continue
        items.append({
            "version": tag.lstrip("v"),
            "tag": tag,
            "date": (r.get("published_at") or "")[:10],
            "prerelease": bool(r.get("prerelease")),
        })
    RELEASES_CACHE["ts"] = now
    RELEASES_CACHE["items"] = items
    return items


def switch_xray_version(target_ver):
    """Upgrade or downgrade Xray-core safely with direct GitHub release zip and auto-rollback."""
    import platform
    import zipfile
    target_ver = (target_ver or "").strip()
    if target_ver != "latest":
        target_ver = target_ver.lstrip("v")
        if not re.match(r"^\d+\.\d+\.\d+(-[a-zA-Z0-9.]+)?$", target_ver):
            raise RuntimeError("版本号格式不正确")

    m = platform.machine()
    arch = "64" if m == "x86_64" else ("arm64-v8a" if m in ("aarch64", "arm64") else "")
    if not arch:
        raise RuntimeError(f"不支持的架构: {m}")

    xray_bin = "/usr/local/bin/xray"
    bak_bin = "/usr/local/bin/xray.bak"
    old_ver = get_xray_version()
    if os.path.exists(xray_bin):
        shutil.copy2(xray_bin, bak_bin)

    url = (
        f"https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-{arch}.zip"
        if target_ver == "latest"
        else f"https://github.com/XTLS/Xray-core/releases/download/v{target_ver}/Xray-linux-{arch}.zip"
    )
    tmp_zip = "/tmp/xray_switch.zip"
    tmp_bin = "/tmp/xray_new_bin"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"QuackUI/{VERSION}"})
        with urllib.request.urlopen(req, timeout=90) as resp, open(tmp_zip, "wb") as f:
            shutil.copyfileobj(resp, f)
        with zipfile.ZipFile(tmp_zip, "r") as zf:
            with zf.open("xray") as src, open(tmp_bin, "wb") as dst:
                shutil.copyfileobj(src, dst)
        os.chmod(tmp_bin, 0o755)
        shutil.move(tmp_bin, xray_bin)
    except Exception as e:
        if os.path.exists(bak_bin):
            shutil.copy2(bak_bin, xray_bin)
            run_cmd(["systemctl", "restart", "xray"])
        raise RuntimeError(f"下载或解压 Xray 失败，已保留原版本 {old_ver}: {str(e)[:180]}")
    finally:
        for p in (tmp_zip, tmp_bin):
            if os.path.exists(p):
                os.remove(p)

    tc, tout, terr = run_cmd(["xray", "run", "-test", "-c", XRAY_CFG], timeout=10)
    rc = 1
    if tc == 0:
        run_cmd(["systemctl", "reset-failed", "xray"], timeout=5)
        rc, _, _ = run_cmd(["systemctl", "restart", "xray"], timeout=15)
        time.sleep(1)
        _, st, _ = run_cmd(["systemctl", "is-active", "xray"], timeout=5)
        if st != "active":
            rc = 1

    if tc != 0 or rc != 0:
        if os.path.exists(bak_bin):
            shutil.copy2(bak_bin, xray_bin)
            run_cmd(["systemctl", "restart", "xray"], timeout=15)
        raise RuntimeError(f"目标版本与当前配置不兼容，已自动回滚到 {old_ver}: {(terr or tout)[-180:]}")

    return {"old_version": old_ver, "new_version": get_xray_version()}


def update_geodata():
    """Download latest GeoIP / GeoSite dat files directly from Loyalsoldier/v2ray-rules-dat."""
    share_dir = "/usr/local/share/xray"
    os.makedirs(share_dir, exist_ok=True)
    files = {
        "geoip.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
        "geosite.dat": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
    }
    for name, url in files.items():
        tmp = os.path.join(share_dir, f".{name}.tmp")
        dst = os.path.join(share_dir, name)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"QuackUI/{VERSION}"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as f:
                shutil.copyfileobj(resp, f)
            if os.path.getsize(tmp) < 500_000:
                raise RuntimeError(f"{name} 文件体积异常")
            shutil.move(tmp, dst)
            os.chmod(dst, 0o644)
        except Exception as e:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise RuntimeError(f"更新 {name} 失败: {str(e)[:160]}")

    run_cmd(["chown", "-R", "xray:xray", share_dir], timeout=5)
    run_cmd(["systemctl", "reset-failed", "xray"], timeout=5)
    code, out, err = run_cmd(["systemctl", "restart", "xray"], timeout=15)
    if code != 0:
        raise RuntimeError(f"重启 Xray 失败: {(err or out)[-160:]}")
    ensure_singbox_cn_rulesets(force=True)
    if os.path.exists(SB_CFG) and read_singbox_cfg().get("inbounds"):
        run_cmd(["systemctl", "reset-failed", "quackui-singbox"], timeout=5)
        run_cmd(["systemctl", "restart", "quackui-singbox"], timeout=10)


def stream_self_check(tag, emit):
    """Run 5-dimension health check step-by-step and emit SSE events in real time."""
    cfg = read_xray_cfg()
    meta_map = get_meta_map()
    ib = next((x for x in cfg.get("inbounds", []) if x.get("tag") == tag), None)
    if not ib:
        ib = next((x for x in cfg.get("inbounds", []) if x.get("streamSettings", {}).get("security") == "reality"), None)
    if not ib:
        emit("error", {"err": "没有可自检的 Reality 节点"})
        return

    tag = ib["tag"]
    rs = ib["streamSettings"]["realitySettings"]
    sni = rs["serverNames"][0]
    pub = meta_map.get(tag, {}).get("public_key") or read_node_info().get("REALITY_PUB", "")
    listen = ib["listen"]
    port = ib["port"]
    probe_ip = detect_public_ipv4() if listen in ("0.0.0.0", "::", "") else listen
    local_addr = "127.0.0.1" if listen in ("0.0.0.0", "::", "") else listen
    is_v6 = ":" in probe_ip

    emit("start", {"tag": tag, "target": f"{probe_ip}:{port}", "sni": sni, "is_v6": is_v6})

    # Kick off Globalping GFW probe in background immediately so it runs concurrently
    gfw_holder = {}
    def _bg_gfw():
        gfw_holder["res"] = gfw_tcp_probe(probe_ip, port)
    t_gfw = threading.Thread(target=_bg_gfw, daemon=True)
    t_gfw.start()

    # Step 1: SNI health
    emit("step", {"id": "sni", "state": "running", "log": f"[1/5] 正在检测伪装目标 {sni}:443 (TLS 1.3 + HTTP/2)..."})
    sc, sout, _ = run_cmd([
        "curl", "-sS", "--max-time", "5", "--tlsv1.3", "--http2",
        "-o", "/dev/null", "-w", "%{http_code} %{time_appconnect}", f"https://{sni}/"
    ], timeout=7)
    s_parts = sout.split()
    sni_code = s_parts[0] if s_parts else "000"
    sni_ms = int(float(s_parts[1]) * 1000) if len(s_parts) > 1 else 0
    sni_ok = sc == 0 and sni_code in ("200", "301", "302", "307", "308")
    emit("step", {
        "id": "sni", "state": "ok" if sni_ok else "fail",
        "detail": f"TLS 1.3 + H2 · HTTP {sni_code} · {sni_ms} ms" if sni_ok else f"HTTP {sni_code}",
        "log": f"[1/5] SNI {sni} -> {'通过' if sni_ok else '异常'} (HTTP {sni_code}, {sni_ms}ms)"
    })

    # Start temporary local Xray Reality client for steps 2, 3, 4
    tmp_cfg = "/tmp/quackui_selfcheck_sse.json"
    user0 = ib["settings"]["clients"][0]
    pq_enc = meta_map.get(tag, {}).get("pq_enc") or "none"
    pq_ver = meta_map.get(tag, {}).get("pq_verify") or ""
    r_cli = {"serverName": sni, "fingerprint": "chrome", "publicKey": pub, "shortId": rs["shortIds"][0]}
    if pq_ver:
        r_cli["mldsa65Verify"] = pq_ver
    net_mode = ib.get("streamSettings", {}).get("network", "raw")
    client_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": 10898, "protocol": "socks"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": local_addr, "port": port,
                "users": [{"id": user0["id"], "encryption": pq_enc, "flow": user0.get("flow", "")}]
            }]},
            "streamSettings": {
                "network": net_mode, "security": "reality",
                "realitySettings": r_cli,
            }
        }]
    }
    if net_mode == "xhttp":
        client_cfg["outbounds"][0]["streamSettings"]["xhttpSettings"] = ib["streamSettings"].get("xhttpSettings", {})
    with open(tmp_cfg, "w", encoding="utf-8") as f:
        json.dump(client_cfg, f)
    p = subprocess.Popen(["xray", "run", "-c", tmp_cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proxy_ok = False
    try:
        # Step 2: Reality E2E -> Google 204
        emit("step", {"id": "proxy", "state": "running", "log": f"[2/5] 启动本机 Reality 客户端连接 {local_addr}:{port} -> 请求 Google 204..."})
        time.sleep(1.3)
        c1, g_out, _ = run_cmd([
            "curl", "-s", "--max-time", "8", "-x", "socks5h://127.0.0.1:10898",
            "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "https://www.google.com/generate_204"
        ], timeout=10)
        parts = g_out.split()
        code_str = parts[0] if parts else "000"
        ms = int(float(parts[1]) * 1000) if len(parts) > 1 else 0
        proxy_ok = c1 == 0 and code_str == "204"
        emit("step", {
            "id": "proxy", "state": "ok" if proxy_ok else "fail",
            "detail": f"HTTP 204 · {ms} ms" if proxy_ok else f"HTTP {code_str}",
            "log": f"[2/5] Reality 代理访问 Google -> {'通过' if proxy_ok else '失败'} (HTTP {code_str}, {ms}ms)"
        })

        # Step 3: Outbound IP check
        emit("step", {"id": "outbound", "state": "running", "log": "[3/5] 正在通过代理查询实际出口 IP (ifconfig.co)..."})
        _, ip_out, _ = run_cmd(["curl", "-s", "--max-time", "6", "-x", "socks5h://127.0.0.1:10898", "https://ifconfig.co"], timeout=8)
        out_ip = ip_out.strip() or "-"
        out_is_v4 = "." in out_ip and ":" not in out_ip
        emit("step", {
            "id": "outbound", "state": "ok" if out_ip != "-" else "fail",
            "detail": f"{out_ip} ({'纯 IPv4' if out_is_v4 else 'IPv6/其他'})",
            "log": f"[3/5] 实际出口 IP -> {out_ip} ({'IPv4' if out_is_v4 else 'Non-IPv4'})"
        })

        # Step 4: CN & telemetry block rule check
        emit("step", {"id": "cn_block", "state": "running", "log": "[4/5] 正在试连 www.baidu.com 与 bugly.qq.com 校验最高优先级大陆与防上报拦截盾..."})
        _, cn_out, _ = run_cmd([
            "curl", "-s", "--max-time", "4", "-x", "socks5h://127.0.0.1:10898",
            "-o", "/dev/null", "-w", "%{http_code}", "https://www.baidu.com/"
        ], timeout=6)
        _, tel_out, _ = run_cmd([
            "curl", "-s", "--max-time", "4", "-x", "socks5h://127.0.0.1:10898",
            "-o", "/dev/null", "-w", "%{http_code}", "https://bugly.qq.com/"
        ], timeout=6)
        cn_blocked = cn_out.strip() in ("", "000") and tel_out.strip() in ("", "000")
        emit("step", {
            "id": "cn_block", "state": "ok" if cn_blocked else "warn",
            "detail": "大陆与遥测均已阻断 (000)" if cn_blocked else f"存在放行 (CN:{cn_out.strip() or '000'} / 遥测:{tel_out.strip() or '000'})",
            "log": f"[4/5] 大陆域名与防上报校验 -> {'全部阻断 (安全)' if cn_blocked else '部分未拦截 (建议开启护盾)'}"
        })
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except Exception:
            p.kill()
        if os.path.exists(tmp_cfg):
            os.remove(tmp_cfg)

    # Step 5: Wait for Globalping CN multi-city TCP port probe
    emit("step", {"id": "gfw", "state": "running", "log": f"[5/5] 正在等待中国大陆多城市探针对 {probe_ip}:{port} 的 TCP 端口检测结果..."})
    t_gfw.join(timeout=24)
    gfw = gfw_holder.get("res", {"status": "unknown", "summary": "探针超时", "cn_probes": []})
    g_state = "ok" if gfw.get("status") == "ok" else ("warn" if gfw.get("status") in ("warn", "unknown") else "fail")
    emit("step", {
        "id": "gfw", "state": g_state, "gfw": gfw,
        "detail": gfw.get("summary", "-"),
        "log": f"[5/5] GFW 阻断检测完成 -> {gfw.get('summary', '-')}"
    })
    emit("done", {"ok": proxy_ok and gfw.get("status") != "blocked", "tag": tag, "is_v6": is_v6, "gfw": gfw})


def build_backup_tar_gz():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for p, arc in [
            (XRAY_CFG, "xray-config.json"),
            (SB_CFG, "singbox.json"),
            (NFT_CFG, "nftables.conf"),
            (NODE_INFO, "node-info.txt"),
            (DB_PATH, "quackui.db"),
            (CUSTOM_V6_IFACE, "60-custom-v6"),
        ]:
            if os.path.exists(p):
                tar.add(p, arcname=arc)
        if os.path.isdir(CERT_DIR):
            tar.add(CERT_DIR, arcname="certs")
        if os.path.isdir(RULES_DIR):
            tar.add(RULES_DIR, arcname="rules")
    return buf.getvalue()


def get_system_stats():
    load1, load5, load15 = os.getloadavg()
    cpus = os.cpu_count() or 1
    mem = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                mem[parts[0].rstrip(":")] = int(parts[1]) * 1024
    mem_total = mem.get("MemTotal", 1)
    mem_used = max(0, mem_total - mem.get("MemAvailable", 0))
    du = shutil.disk_usage("/")
    with open("/proc/uptime", "r", encoding="utf-8") as f:
        up_sec = int(float(f.read().split()[0]))

    svcs = {}
    for s in ("xray", "nftables", "fail2ban"):
        _, o, _ = run_cmd(["systemctl", "is-active", s], timeout=3)
        svcs[s] = o or "unknown"
    sb_ver = get_singbox_version()
    if sb_ver:
        _, sbo, _ = run_cmd(["systemctl", "is-active", "quackui-singbox"], timeout=3)
        svcs["singbox"] = sbo or "inactive"
    else:
        svcs["singbox"] = "not-installed"

    f2b_cur = f2b_tot = 0
    _, f2b_out, _ = run_cmd(["fail2ban-client", "status", "sshd"], timeout=3)
    for line in f2b_out.splitlines():
        if "Currently banned:" in line:
            f2b_cur = int(line.split(":")[-1].strip() or 0)
        elif "Total banned:" in line:
            f2b_tot = int(line.split(":")[-1].strip() or 0)

    _, ss_out, _ = run_cmd(["ss", "-Htn", "state", "established", "( sport = :443 )"], timeout=3)
    conns = len([l for l in ss_out.splitlines() if l.strip()])
    _, xray_ver, _ = run_cmd(["xray", "version"], timeout=3)
    xray_ver_short = xray_ver.splitlines()[0].split()[1] if xray_ver else "-"
    _, bbr_out, _ = run_cmd(["sysctl", "-n", "net.ipv4.tcp_congestion_control"], timeout=2)
    _, kern_out, _ = run_cmd(["uname", "-r"], timeout=2)
    os_name = "Linux"
    if os.path.exists("/etc/os-release"):
        with open("/etc/os-release", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    os_name = line.split("=", 1)[1].strip().strip('"')
                    break
    pub_v4 = detect_public_ipv4()
    try:
        _, _, _, pub_v6 = detect_default_v6_iface_and_prefix()
    except Exception:
        pub_v6 = "-"

    return {
        "version": VERSION,
        "xray_version": xray_ver_short,
        "singbox_version": sb_ver or "-",
        "os": os_name,
        "kernel": kern_out or "-",
        "tcp_cc": bbr_out or "-",
        "ipv4": pub_v4,
        "ipv6": pub_v6,
        "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "cpus": cpus,
        "mem_used": mem_used,
        "mem_total": mem_total,
        "disk_used": du.used,
        "disk_total": du.total,
        "uptime_sec": up_sec,
        "services": svcs,
        "fail2ban": {"current": f2b_cur, "total": f2b_tot},
        "active_conns": conns,
    }


def read_web(name):
    with open(os.path.join(WEB_DIR, name), "r", encoding="utf-8") as f:
        return f.read()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _authed(self):
        hdr = self.headers.get("Cookie", "")
        c = cookies.SimpleCookie()
        c.load(hdr)
        m = c.get("quackui_sid")
        if not m:
            return False
        if SESSIONS.get(m.value, 0) > time.time():
            return True
        SESSIONS.pop(m.value, None)
        return False

    def _send_json(self, obj, status=200):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, body, status=200, extra_headers=None):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _redirect(self, loc, extra_headers=None):
        self.send_response(302)
        self.send_header("Location", loc)
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/login":
            self._send_html(read_web("login.html").replace("__ERR__", ""))
            return
        if path == "/logout":
            self._redirect("/login", [("Set-Cookie", "quackui_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")])
            return
        if not self._authed():
            if path.startswith("/api/"):
                self._send_json({"ok": False, "err": "unauthorized"}, 401)
            else:
                self._redirect("/login")
            return

        if path == "/":
            self._send_html(read_web("index.html"))
        elif path == "/api/status":
            cfg = read_xray_cfg()
            traffic = get_traffic_summary()
            mon_cfg = get_monitor_cfg()
            with DB_LOCK, db_conn() as conn:
                hi_cnt = conn.execute("SELECT COUNT(*) FROM access_logs WHERE risk='high'").fetchone()[0]
            self._send_json({
                "sys": get_system_stats(),
                "traffic": traffic,
                "nodes": list_all_nodes(cfg, traffic["by_tag"]),
                "routing": get_routing_state(cfg),
                "socks5": get_socks5_cfg(),
                "monitor": {"enabled": mon_cfg.get("enabled", True), "block_adult": mon_cfg.get("block_adult", False), "high_risk": int(hi_cnt or 0)},
            })
        elif path == "/api/monitor":
            from urllib.parse import parse_qs, urlparse
            qs = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items() if v}
            self._send_json({"ok": True, "data": query_access_monitor(qs)})
        elif path == "/api/logs":
            _, xray_log, _ = run_cmd(["journalctl", "-u", "xray", "-n", "40", "--no-pager"], timeout=5)
            _, sb_log, _ = run_cmd(["journalctl", "-u", "quackui-singbox", "-n", "40", "--no-pager"], timeout=5)
            _, f2b_log, _ = run_cmd(["fail2ban-client", "status", "sshd"], timeout=4)
            _, nft_log, _ = run_cmd(["nft", "list", "ruleset"], timeout=4)
            self._send_json({"xray": xray_log, "singbox": sb_log or "sing-box 未运行或暂无日志", "fail2ban": f2b_log, "firewall": nft_log})
        elif path == "/api/xray/releases":
            force = "force=1" in self.path
            try:
                items = fetch_xray_releases(force=force)
                self._send_json({
                    "ok": True,
                    "current": get_xray_version(),
                    "has_backup": os.path.exists("/usr/local/bin/xray.bak"),
                    "releases": items,
                })
            except Exception as e:
                self._send_json({"ok": False, "current": get_xray_version(), "err": str(e)}, 502)
        elif path == "/api/self-check/stream":
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            tag = (qs.get("tag") or ["reality-in"])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            def emit(ev, payload):
                chunk = f"event: {ev}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()

            try:
                stream_self_check(tag, emit)
            except Exception as e:
                try:
                    emit("error", {"err": str(e)})
                except Exception:
                    pass
        elif path == "/api/subscription":
            self._send_json({"ok": True, "data": build_subscription_bundle()})
        elif path == "/api/raw-config":
            from urllib.parse import parse_qs, urlparse
            eng = (parse_qs(urlparse(self.path).query).get("engine") or ["xray"])[0]
            self._send_json({"ok": True, "engine": eng, "content": get_raw_config(eng)})
        elif path == "/api/backup":
            data = build_backup_tar_gz()
            fname = f"quackui-backup-{datetime.date.today().strftime('%Y%m%d')}.tar.gz"
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_error(404)

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(min(length, 65536)).decode("utf-8", errors="ignore")

        if path == "/login":
            ip = self.client_address[0]
            fails, until = LOGIN_FAILS.get(ip, [0, 0])
            if until > time.time():
                self._send_html(read_web("login.html").replace("__ERR__", '<div class="err">Too many attempts / 尝试次数过多，请 5 分钟后再试</div>'), 429)
                return
            pw = ""
            for pair in body.split("&"):
                if pair.startswith("password="):
                    pw = unquote_plus(pair.split("=", 1)[1])
            cfg = load_cfg()
            if hmac.compare_digest(hash_password(pw, cfg["salt"]), cfg["password_hash"]):
                LOGIN_FAILS.pop(ip, None)
                tok = secrets.token_hex(24)
                SESSIONS[tok] = time.time() + 86400 * 7
                self._redirect("/", [("Set-Cookie", f"quackui_sid={tok}; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax")])
            else:
                fails += 1
                LOGIN_FAILS[ip] = [fails, time.time() + 300 if fails >= 5 else 0]
                self._send_html(read_web("login.html").replace("__ERR__", '<div class="err">Wrong password / 密码错误</div>'), 401)
            return

        if not self._authed():
            self._send_json({"ok": False, "err": "unauthorized"}, 401)
            return

        try:
            data = json.loads(body) if body.strip().startswith("{") else {}
            if path == "/api/qr":
                uri = data.get("uri", "")
                self._send_json({"ok": True, "svg": make_qr_svg(uri)})
            elif path == "/api/nodes/add":
                tag = add_node(data)
                self._send_json({"ok": True, "tag": tag, "msg": f"节点 {tag} 已创建并生效"})
            elif path == "/api/nodes/toggle":
                en = toggle_node(data.get("tag", ""))
                self._send_json({"ok": True, "enabled": en, "msg": "节点已启用" if en else "节点已停用"})
            elif path == "/api/nodes/delete":
                delete_node(data.get("tag", ""))
                self._send_json({"ok": True, "msg": "节点已删除"})
            elif path == "/api/nodes/rename":
                nr = rename_node(data.get("tag", ""), data.get("remark", ""))
                self._send_json({"ok": True, "msg": f"节点备注已更新为 {nr}"})
            elif path == "/api/nodes/limits":
                set_node_limits(data.get("tag", ""), data.get("quota_gb", 0), data.get("expire_date", ""))
                self._send_json({"ok": True, "msg": "节点流量限额与到期时间已更新"})
            elif path == "/api/nodes/reset-traffic":
                reset_node_traffic(data.get("tag", ""))
                self._send_json({"ok": True, "msg": "节点累计流量已清零"})
            elif path == "/api/nodes/clients/add":
                cname = add_node_client(data.get("tag", ""), data.get("name", ""))
                self._send_json({"ok": True, "msg": f"已添加子用户 {cname}"})
            elif path == "/api/nodes/clients/delete":
                del_node_client(data.get("tag", ""), data.get("index", -1))
                self._send_json({"ok": True, "msg": "已移除该子用户"})
            elif path == "/api/raw-config":
                save_raw_config(data.get("engine", "xray"), data.get("content", ""))
                self._send_json({"ok": True, "msg": f"{data.get('engine', 'xray')} 配置校验通过并已生效"})
            elif path == "/api/rotate-v6":
                nv6 = rotate_ipv6_for_node(data.get("tag", "reality-in"))
                self._send_json({"ok": True, "msg": f"已切换到新 IPv6: {nv6}"})
            elif path == "/api/set-sni":
                ns = update_sni_for_node(data.get("tag", "reality-in"), data.get("sni", ""))
                self._send_json({"ok": True, "msg": f"已切换伪装域名为 {ns}"})
            elif path == "/api/rotate-cred":
                u, s = rotate_cred_for_node(data.get("tag", "reality-in"))
                self._send_json({"ok": True, "msg": f"已重置密钥 (UUID: {u[:8]}... / SID: {s})"})
            elif path == "/api/routing":
                sh = apply_routing_state(data)
                self._send_json({"ok": True, "data": sh, "msg": "最高优先级大陆域名与防上报拦截策略已同步至双内核"})
            elif path == "/api/routing/test-shield":
                res = test_cn_shield_live()
                msg = f"防上报护盾实测通过 ({res['passed']}/{res['total']} 项全部达标)" if res["ok"] else f"检测完成 ({res['passed']}/{res['total']} 项通过，请检查未启用项)"
                self._send_json({"ok": True, "data": res, "msg": msg})
            elif path == "/api/monitor/config":
                mon = save_monitor_settings(data)
                st_txt = "已开启流量内容访问监测" if mon["enabled"] else "已关闭访问监测并恢复无痕模式"
                if mon["block_adult"]:
                    st_txt += " · 已启用成人/不良网站自动拦截"
                self._send_json({"ok": True, "data": mon, "msg": st_txt})
            elif path == "/api/monitor/block-domain":
                root = quick_block_visited_domain(data.get("domain", ""))
                self._send_json({"ok": True, "domain": root, "msg": f"已将 {root} 加入最高优先级屏蔽黑名单并立即阻断"})
            elif path == "/api/monitor/clear":
                clear_access_logs()
                self._send_json({"ok": True, "msg": "历史访问监测日志已清空"})
            elif path == "/api/socks5/test":
                res = test_socks5_connectivity(
                    data.get("host", ""),
                    data.get("port", 1080),
                    data.get("username", ""),
                    data.get("password", ""),
                )
                self._send_json({"ok": True, "data": res, "msg": f"SOCKS5 连通成功 · 出口 {res['ip']} ({res['country']} {res['city']})"})
            elif path == "/api/socks5/save":
                s5 = save_socks5_routing(data)
                msg = f"家宽 SOCKS5 路由已启用 ({s5['host']}:{s5['port']})" if s5["enabled"] else "已关闭家宽 SOCKS5 路由，恢复 VPS 直出"
                self._send_json({"ok": True, "data": s5, "msg": msg})
            elif path == "/api/restart-xray":
                code, _, err = run_cmd(["systemctl", "restart", "xray"])
                if code != 0:
                    raise RuntimeError(err)
                self._send_json({"ok": True, "msg": "Xray 服务已重启"})
            elif path == "/api/xray/switch-version":
                res = switch_xray_version(data.get("version", ""))
                self._send_json({
                    "ok": True,
                    "data": res,
                    "msg": f"Xray 已从 {res['old_version']} 切换到 {res['new_version']}",
                })
            elif path == "/api/xray/update-geodata":
                update_geodata()
                self._send_json({"ok": True, "msg": "GeoIP / GeoSite 数据已更新并重启 Xray"})
            elif path == "/api/singbox/install":
                ver = install_or_upgrade_singbox()
                self._send_json({"ok": True, "version": ver, "msg": f"sing-box v{ver} 已安装/更新就绪"})
            elif path == "/api/self-check":
                res = self_check_node(data.get("tag", "reality-in"), include_gfw=bool(data.get("gfw", True)))
                self._send_json({"ok": res["ok"], "data": res, "msg": "节点全面体检完成" if res["ok"] else "检测到异常项"})
            elif path == "/api/change-password":
                old_pw = data.get("old_password", "")
                new_pw = data.get("new_password", "")
                if len(new_pw) < 8:
                    raise RuntimeError("新密码至少需要 8 位字符")
                cfg = load_cfg()
                if not hmac.compare_digest(hash_password(old_pw, cfg["salt"]), cfg["password_hash"]):
                    raise RuntimeError("当前密码不正确")
                new_salt = secrets.token_hex(16)
                cfg["salt"] = new_salt
                cfg["password_hash"] = hash_password(new_pw, new_salt)
                save_cfg(cfg)
                info = read_node_info()
                info["PANEL_PASSWORD"] = new_pw
                write_node_info(info)
                self._send_json({"ok": True, "msg": "面板密码已更新"})
            else:
                self._send_json({"ok": False, "err": "not found"}, 404)
        except Exception as e:
            self._send_json({"ok": False, "err": str(e)}, 400)


if __name__ == "__main__":
    init_db()
    ensure_shield_synced_on_boot()
    t = threading.Thread(target=traffic_worker, daemon=True)
    t.start()
    t_aud = threading.Thread(target=audit_worker, daemon=True)
    t_aud.start()
    cfg = load_cfg()
    host = cfg.get("host", "127.0.0.1")
    port = int(cfg.get("port", 8088))
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"QuackUI v{VERSION} listening on http://{host}:{port}", flush=True)
    srv.serve_forever()
