#!/usr/bin/env python3

import base64
import errno
import hashlib
import hmac
import ipaddress
import itertools
import json
import os
import select
import shlex
import py_compile
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait as futures_wait
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONFIG_DIR = "/opt/tunnel"
NODE_CONF = os.path.join(CONFIG_DIR, "node.conf")
LOG = os.path.join(CONFIG_DIR, "node-agent.log")
SERVICE_FILE = "/etc/systemd/system/tnl-node.service"
SELF_PATH = os.path.realpath(__file__)
INSTALLED = os.path.join(CONFIG_DIR, "tnl-node.py")
TLS_PEM = os.path.join(CONFIG_DIR, "tls.pem")
_tls_pin = ""

CORE_BIN = os.path.join(CONFIG_DIR, "tnl-core")
CORE_DIR = os.path.join(CONFIG_DIR, "core")
FRONT_DIR = os.path.join(CONFIG_DIR, "front")
FRONT_CFG = os.path.join(FRONT_DIR, "front.json")
FRONT_UNIT = "tnl-front"
RELAY_CFG = os.path.join(FRONT_DIR, "relay.json")
XTABLES_LOCK = "/run/xtables.lock"
_core_lock = threading.Lock()
_core_sha_cache = {"mtime": None, "sha": ""}
_core_sha_lock = threading.Lock()
OBFS_DATA_PAD_MAX = 64

NAME_RE = re.compile(r"^[A-Za-z0-9_]+$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]*$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")

TRUSTED_CONNS = 32
OPEN_CONNS = 32
OPEN_PER_IP = 4
TRUSTED_MAX = 8

AGENT_VERSION = "dev"
_trusted_sem = threading.BoundedSemaphore(TRUSTED_CONNS)
_open_sem = threading.BoundedSemaphore(OPEN_CONNS)
_open_per_ip = {}
_trusted_ips = []
_slot_lock = threading.Lock()
_apply_lock = threading.Lock()
_restart_pending = threading.Event()
_central_cb = None
_central_cb_lock = threading.Lock()
_last_reported_ips = None
CHECKIN_GAP = 20


def load_conf():
    with open(NODE_CONF) as f:
        return json.load(f)


def _write_json_durable(path, obj):
    _write_durable(path, json.dumps(obj, indent=2))


def _write_durable(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    fd = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save_conf(conf):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    _write_json_durable(NODE_CONF, conf)


def run(args, timeout=60, stdin=None):
    try:
        p = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError as e:
        return 127, "", str(e)


def must(args, timeout=60, stdin=None):
    rc, out, err = run(args, timeout=timeout, stdin=stdin)
    if rc != 0:
        raise RuntimeError((err or out or ("rc=" + str(rc))).strip() + "  [" + " ".join(args) + "]")
    return rc, out, err


def logline(msg):
    try:
        with open(LOG, "a") as f:
            f.write(f"[{int(time.time())}] {msg}\n")
    except Exception:
        pass


def is_ipv4(s):
    try:
        return isinstance(ipaddress.ip_address(s), ipaddress.IPv4Address)
    except Exception:
        return False


def _as_bool(v):
    return v is True or (isinstance(v, str) and v.strip().lower() in ("1", "true", "yes", "on"))


def valid_cidr(s, want6):
    if "/" not in str(s):
        return False
    try:
        return ipaddress.ip_network(s, strict=False).version == (6 if want6 else 4)
    except Exception:
        return False


def ip2int(s):
    return int(ipaddress.IPv4Address(s))


def derive_tunnel_ip(subnet, host):
    net = ipaddress.ip_network(subnet, strict=False)
    return f"{net.network_address + host}/{net.prefixlen}"


def raw_configs():
    out = []
    if not os.path.isdir(CONFIG_DIR):
        return out
    for fn in sorted(os.listdir(CONFIG_DIR)):
        if fn.endswith(".json"):
            c = read_config(fn[:-5])
            if c and c.get("name"):
                out.append(c)
    return out


def public_configs():
    out = []
    for c in raw_configs():
        c = dict(c)
        c.pop("psk", None)
        out.append(c)
    return out


def read_config(name):
    if not NAME_RE.match(name or ""):
        return None
    path = os.path.join(CONFIG_DIR, name + ".json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


def write_config(name, obj):
    if not NAME_RE.match(name):
        raise ValueError("bad name")
    _write_json_durable(os.path.join(CONFIG_DIR, name + ".json"), obj)


def used_ids():
    ids = set()
    for c in raw_configs():
        try:
            ids.add(int(c.get("id")))
        except Exception:
            pass
    return ids


UPLINK_RE = re.compile(r"^(eth|ens|eno|enp|enx|em|bond|venet|vmbr|br)[0-9a-z]*$|^p[0-9]+p[0-9]+$")
ROUTE_DEV_TTL = 10
_route_dev = {"ts": 0.0, "dev": None}


def _default_route_dev():
    now = time.monotonic()
    if _route_dev["ts"] and now - _route_dev["ts"] < ROUTE_DEV_TTL:
        return _route_dev["dev"]
    dev = None
    rc, out, _ = run(["ip", "route", "show", "default"])
    for line in out.splitlines():
        parts = line.split()
        if "dev" in parts and parts.index("dev") + 1 < len(parts):
            dev = parts[parts.index("dev") + 1]
            break
    _route_dev.update(ts=now, dev=dev)
    return dev


def list_ifaces():
    rc, out, _ = run(["ip", "-o", "link", "show"])
    res = []
    for line in out.splitlines():
        parts = line.split(": ")
        if len(parts) < 2:
            continue
        name = parts[1].split("@")[0].strip()
        if UPLINK_RE.match(name):
            res.append(name)
    dev = _default_route_dev()
    if dev and dev not in res and IFACE_RE.match(dev) and dev not in {c.get("name") for c in raw_configs()}:
        res.append(dev)
    return res


def iface_ips(iface):
    if not IFACE_RE.match(iface):
        return []
    rc, out, _ = run(["ip", "-4", "-o", "addr", "show", "dev", iface, "scope", "global"])
    ips = []
    for line in out.splitlines():
        parts = line.split()
        for i, tok in enumerate(parts):
            if tok == "inet" and i + 1 < len(parts):
                ips.append(parts[i + 1].split("/")[0])
    return ips


def all_ips():
    return {i: iface_ips(i) for i in list_ifaces()}


def all_addrs():
    rc, out, _ = run(["ip", "-o", "addr", "show", "scope", "global"])
    res = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[2] in ("inet", "inet6"):
            ips = res.setdefault(parts[1].split("@")[0], [])
            ips.append(parts[3])
            if len(parts) > 5 and parts[4] == "peer":
                ips.append(parts[5])
    return res


def local_ips_flat():
    return [ip for ips in all_ips().values() for ip in ips]


def default_iface():
    dev = _default_route_dev()
    if dev:
        return dev
    ifs = list_ifaces()
    return ifs[0] if ifs else None


def iface_for_ip(ip):
    for i, ips in all_ips().items():
        if ip and ip in ips:
            return i
    return default_iface()


def primary_ip():
    dev = default_iface()
    if dev:
        ips = iface_ips(dev)
        if ips:
            return ips[0]
    for i in list_ifaces():
        ips = iface_ips(i)
        if ips:
            return ips[0]
    return None


def base_mtu(dev):
    if IFACE_RE.match(dev):
        rc, out, _ = run(["ip", "link", "show", dev])
        m = re.search(r"\bmtu (\d+)", out) if rc == 0 else None
        if m:
            return int(m.group(1))
    raise RuntimeError("mtu of iface %s unreadable" % dev)


def _modprobe(*mods):
    for m in mods:
        run(["modprobe", m])


def enable_ip_forward():
    run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    try:
        lines = []
        if os.path.isfile("/etc/sysctl.conf"):
            with open("/etc/sysctl.conf") as f:
                lines = [ln for ln in f if not ln.strip().startswith("net.ipv4.ip_forward")]
        lines.append("net.ipv4.ip_forward=1\n")
        with open("/etc/sysctl.conf", "w") as f:
            f.writelines(lines)
    except Exception:
        pass


TUNING_DROPIN = "/etc/sysctl.d/99-angize-tuning.conf"
TUNING_MODLOAD = "/etc/modules-load.d/angize-bbr.conf"
TUNING_PREV = os.path.join(CONFIG_DIR, "tuning_prev.json")
KERNEL_TUNING = [
    ("net.core.default_qdisc", "fq"),
    ("net.core.rmem_max", "16777216"),
    ("net.core.wmem_max", "16777216"),
    ("net.core.netdev_max_backlog", "16384"),
    ("net.ipv4.tcp_rmem", "4096 131072 16777216"),
    ("net.ipv4.tcp_wmem", "4096 65536 16777216"),
    ("net.ipv4.tcp_mtu_probing", "1"),
]


def _sysctl_get(key):
    try:
        with open("/proc/sys/" + key.replace(".", "/")) as f:
            return " ".join(f.read().split())
    except Exception:
        return ""


def _bbr_available():
    if "bbr" in _sysctl_get("net.ipv4.tcp_available_congestion_control").split():
        return True
    run(["modprobe", "tcp_bbr"])
    return "bbr" in _sysctl_get("net.ipv4.tcp_available_congestion_control").split()


def tuning_active():
    return os.path.isfile(TUNING_PREV)


def _tuning_knobs(bbr):
    return KERNEL_TUNING + ([("net.ipv4.tcp_congestion_control", "bbr")] if bbr else [])


def tuning_status():
    active = tuning_active()
    bbr = _bbr_available()
    overridden = []
    if active:
        for k, want in _tuning_knobs(bbr):
            now = _sysctl_get(k)
            if now != want:
                overridden.append({"key": k, "want": want, "now": now})
    return {
        "active": active,
        "cc": _sysctl_get("net.ipv4.tcp_congestion_control"),
        "qdisc": _sysctl_get("net.core.default_qdisc"),
        "bbr_available": bbr,
        "overridden": overridden,
    }


def apply_kernel_tuning():
    if not tuning_active():
        prev = {k: _sysctl_get(k) for k, _ in _tuning_knobs(True)}
        err = _atomic_write_json(TUNING_PREV, prev)
        if err:
            logline(f"kernel tuning: could not save originals, NOT applying: {err}")
            return err
    bbr = _bbr_available()
    if not bbr:
        logline("kernel tuning: bbr unavailable — leaving the default congestion control")
    knobs = _tuning_knobs(bbr)
    for k, v in knobs:
        run(["sysctl", "-w", f"{k}={v}"])
    if bbr:
        try:
            with open(TUNING_MODLOAD, "w", encoding="utf-8") as f:
                f.write("tcp_bbr\n")
        except Exception as e:
            logline(f"kernel tuning modules-load: {e}")
    try:
        body = ["# Angize node tuning (part B) - managed by tnl-node; toggle from the panel to revert.\n"]
        body += [f"{k} = {v}\n" for k, v in knobs]
        with open(TUNING_DROPIN, "w", encoding="utf-8") as f:
            f.writelines(body)
    except Exception as e:
        logline(f"kernel tuning persist: {e}")
    return None


def revert_kernel_tuning():
    if not tuning_active():
        for p in (TUNING_DROPIN, TUNING_MODLOAD):
            try:
                if os.path.isfile(p):
                    os.remove(p)
            except Exception:
                pass
        return
    prev = {}
    try:
        with open(TUNING_PREV, encoding="utf-8") as f:
            prev = json.load(f)
    except Exception:
        prev = {}
    for k, v in prev.items():
        if v:
            run(["sysctl", "-w", f"{k}={v}"])
    for p in (TUNING_DROPIN, TUNING_MODLOAD, TUNING_PREV):
        try:
            if os.path.isfile(p):
                os.remove(p)
        except Exception as e:
            logline(f"kernel tuning revert rm {p}: {e}")


def _up_netdev(name, cfg, overhead, v6=False):
    addr = ["ip", "-6", "addr", "add", cfg["tunnel_ip"], "dev", name] if v6 else ["ip", "addr", "add", cfg["tunnel_ip"], "dev", name]
    must(addr)
    must(["ip", "link", "set", name, "up"])
    must(["ip", "link", "set", "dev", name, "mtu", str(base_mtu(cfg.get("iface")) - overhead)])


def build_vxlan(cfg):
    name = cfg["name"]
    _modprobe("vxlan")
    run(["ip", "link", "del", name])
    must(["ip", "link", "add", name, "type", "vxlan", "id", str(cfg["id"]),
         "local", cfg["local_ip"], "remote", cfg["remote_ip"], "dstport", str(cfg["port"])])
    _up_netdev(name, cfg, 50)


def build_gre(cfg):
    name = cfg["name"]
    _modprobe("ip_gre")
    run(["ip", "link", "del", name])
    must(["ip", "link", "add", name, "type", "gre",
         "local", cfg["local_ip"], "remote", cfg["remote_ip"], "key", str(cfg["id"])])
    _up_netdev(name, cfg, 28)


def build_sit(cfg):
    name = cfg["name"]
    run(["ip", "link", "del", name])
    must(["ip", "tunnel", "add", name, "mode", "sit", "remote", cfg["remote_ip"],
         "local", cfg["local_ip"], "ttl", "255"])
    _up_netdev(name, cfg, 20, v6=True)


def build_ipip(cfg):
    name = cfg["name"]
    _modprobe("ipip")
    run(["ip", "link", "del", name])
    must(["ip", "tunnel", "add", name, "mode", "ipip", "remote", cfg["remote_ip"],
         "local", cfg["local_ip"], "ttl", "255"])
    _up_netdev(name, cfg, 20)


def _l2tp_ids(cfg):
    return int(cfg["id"]), int(cfg["port"])


def _l2tp_clear(cfg):
    tid = str(cfg["id"])
    run(["ip", "l2tp", "del", "session", "tunnel_id", tid, "session_id", tid])
    run(["ip", "l2tp", "del", "tunnel", "tunnel_id", tid])
    run(["ip", "link", "del", cfg["name"]])


def build_l2tp(cfg):
    name = cfg["name"]
    tid, port = _l2tp_ids(cfg)
    _modprobe("l2tp_eth", "l2tp_netlink")
    _l2tp_clear(cfg)
    must(["ip", "l2tp", "add", "tunnel", "tunnel_id", str(tid), "peer_tunnel_id", str(tid),
         "encap", "udp", "local", cfg["local_ip"], "remote", cfg["remote_ip"],
         "udp_sport", str(port), "udp_dport", str(port)])
    must(["ip", "l2tp", "add", "session", "name", name, "tunnel_id", str(tid),
         "session_id", str(tid), "peer_session_id", str(tid)])
    _up_netdev(name, cfg, 54)


def build_fou(cfg):
    name = cfg["name"]
    port = int(cfg["port"])
    _modprobe("fou", "ipip")
    run(["ip", "link", "del", name])
    run(["ip", "fou", "add", "port", str(port), "ipproto", "4"])
    must(["ip", "link", "add", "name", name, "type", "ipip", "remote", cfg["remote_ip"],
         "local", cfg["local_ip"], "ttl", "255", "encap", "fou",
         "encap-sport", "auto", "encap-dport", str(port)])
    _up_netdev(name, cfg, 28)


def _ipsec_spis(tid):
    return 0x10000 + tid, 0x20000 + tid


def _ipsec_params(cfg):
    tid = int(cfg["id"])
    psk = str(cfg.get("psk") or "")
    enc = hashlib.sha256((psk + "|enc").encode()).hexdigest()
    auth = hashlib.sha256((psk + "|auth").encode()).hexdigest()
    spi_lo, spi_hi = _ipsec_spis(tid)
    local_smaller = ip2int(cfg["local_ip"]) < ip2int(cfg["remote_ip"])
    spi_out, spi_in = (spi_lo, spi_hi) if local_smaller else (spi_hi, spi_lo)
    return tid, enc, auth, spi_out, spi_in


def _ipsec_policy_key(dirn, tid):
    return ["dir", dirn, "src", "0.0.0.0/0", "dst", "0.0.0.0/0", "if_id", str(tid)]


def _ipsec_clear(cfg):
    name = cfg["name"]
    tid = int(cfg["id"])
    for spi in _ipsec_spis(tid):
        run(["ip", "xfrm", "state", "deleteall", "proto", "esp", "spi", hex(spi)])
    for dirn in ("out", "in", "fwd"):
        run(["ip", "xfrm", "policy", "delete"] + _ipsec_policy_key(dirn, tid))
    run(["ip", "link", "del", name])


def build_ipsec(cfg):
    name, local, remote = cfg["name"], cfg["local_ip"], cfg["remote_ip"]
    tid, enc, auth, spi_out, spi_in = _ipsec_params(cfg)
    _modprobe("esp4", "xfrm_interface")
    _ipsec_clear(cfg)
    common = " proto esp mode tunnel reqid %d replay-window 32 enc cbc(aes) 0x%s auth hmac(sha256) 0x%s if_id %d\n" % (
        tid, enc, auth, tid)
    must(["ip", "-batch", "-"], stdin="xfrm state add src %s dst %s spi %s%sxfrm state add src %s dst %s spi %s%s" % (
        local, remote, hex(spi_out), common, remote, local, hex(spi_in), common))
    for dirn, s, dst in (("out", local, remote), ("in", remote, local), ("fwd", remote, local)):
        must(["ip", "xfrm", "policy", "add"] + _ipsec_policy_key(dirn, tid) +
             ["tmpl", "src", s, "dst", dst, "proto", "esp", "reqid", str(tid), "mode", "tunnel"])
    phys = iface_for_ip(local)
    must(["ip", "link", "add", name, "type", "xfrm", "dev", phys, "if_id", str(tid)])
    _up_netdev(name, cfg, 80)


def _core_arch():
    m = os.uname().machine
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m, "")


def _core_ref():
    try:
        return str(load_conf().get("core_version") or "").strip()
    except Exception:
        return ""


def _installed_core_sha():
    try:
        st = os.stat(CORE_BIN)
        with _core_sha_lock:
            if _core_sha_cache["mtime"] != st.st_mtime:
                with open(CORE_BIN, "rb") as f:
                    _core_sha_cache["sha"] = hashlib.sha256(f.read()).hexdigest()
                _core_sha_cache["mtime"] = st.st_mtime
            return _core_sha_cache["sha"]
    except Exception:
        return ""


class CoreMissing(RuntimeError):
    pass


def _ensure_core():
    if not os.path.isfile(CORE_BIN):
        raise CoreMissing("core not installed on this node (push it from the panel)")


RAW_HEADER_LEN = {"bare": 0, "ipip": 28, "etherip": 2, "ipcomp": 4, "gre": 32, "icmp": 8, "udp": 8,
                  "esp": 8, "l2tpv3": 8, "tcp": 32, "ah": 24, "sctp": 12}
RAW_PROTO_NUM = {"bare": 253, "ipip": 4, "etherip": 97, "ipcomp": 108, "gre": 47, "icmp": 1, "udp": 17,
                 "esp": 50, "l2tpv3": 115, "tcp": 6, "ah": 51, "sctp": 132}
PORTED_RAW_PROFILES = ("udp", "tcp", "sctp")
RAW_FACADE_PROFILES = ("udp", "tcp")
RAW_SUM_PROFILES = ("udp", "tcp", "sctp", "icmp")
MAX_WORKERS = 8
MAX_SPROT_EVERY = 60
MAX_DPORTS = 16
MIN_BAND_LO = 1024
MIN_BAND_SPAN = 100
MAX_PORT_TRIES = 60
MAX_FEC_DATA = 64
MAX_HOP_BUDGET = 8
MIN_ROTATE_SECS = 10
QUEUEING_TRANSPORTS = ("raw", "udp")
BUF_KNOBS = (("sock_buf", QUEUEING_TRANSPORTS), ("tcp_buf", ("tcp", "ws")))


def band_ok(lo, hi):
    return MIN_BAND_LO <= lo <= hi <= 65535 and hi - lo + 1 >= MIN_BAND_SPAN


def _rotate_secs(d, key, hi):
    n = int(d[key])
    if n < 0 or n > hi or 0 < n < MIN_ROTATE_SECS:
        raise ValueError("%s must be 0 or between %d and %d" % (key, MIN_ROTATE_SECS, hi))
    return n


def _live_local(name, key, ips):
    live = set(local_ips_flat())
    keep, gone = [], []
    for ip in ips:
        (keep if ip in live else gone).append(ip)
    if gone:
        logline("%s: dropped %s from %s -- not an address on this node any more"
                % (name, ", ".join(gone), key))
    return keep


def _ordered_pool(primary, extras):
    seen, ordered = set(), []
    for ip in [primary] + [str(v) for v in (extras or [])]:
        if ip and ip not in seen:
            seen.add(ip)
            ordered.append(ip)
    return ordered


_FLOW_RANGES = {"http_up_workers": (1, 96), "http_up_batch_kb": (8, 512),
                "http_up_rate": (0, 1000), "http_streams": (1, 16)}


def _flow_fields(d, obj, role):
    http = obj.get("cdn_carrier") == "http"
    chunk_up = obj.get("cdn_uplink") == "chunked"
    ranged = obj.get("cdn_download_mode") == "chunked" or (obj.get("cdn_uplink"), obj.get("cdn_downlink")) == ("direct", "chunked")
    client = role == "client"
    fields = {}
    for key, (lo, hi) in _FLOW_RANGES.items():
        if key not in d:
            continue
        streams = key == "http_streams"
        supported = obj.get("cdn_carrier") in ("http", "grpc") if streams else http or chunk_up
        if ranged or not supported:
            raise ValueError(f"{key} is unavailable for this carrier and path")
        value = d[key]
        if type(value) is not int or not lo <= value <= hi:
            raise ValueError(f"{key} must be an integer between {lo} and {hi}")
        if (streams or key == "http_up_rate") and not client:
            continue
        if key == "http_up_batch_kb" and client and not http:
            continue
        fields[key] = value
    return fields


def _core_config(cfg):
    name = cfg["name"]
    cipher = cfg["cipher"]
    crypto_on = bool(cfg.get("psk")) and cipher != "none"
    transport = cfg["transport"]
    raw_profile, raw_down = _raw_pair(cfg)
    obfs = cfg["obfs"]
    if transport == "raw":
        outer = 20 + max(RAW_HEADER_LEN.get(raw_profile, 0), RAW_HEADER_LEN.get(raw_down, 0))
    elif transport == "ws":
        outer = 40 + 14
    else:
        outer = 40 if transport == "tcp" else 28
    stream = transport in ("tcp", "ws")
    if obfs:
        framing = (2 if stream else 0) + 3 + OBFS_DATA_PAD_MAX
    else:
        framing = 4 if stream else 2
    overhead = outer + framing
    if crypto_on:
        overhead += (40 if cipher == "xchacha20-poly1305" else 28) + 12
    if transport in ("udp", "raw") and bool(cfg.get("fec")):
        overhead += 13
    iface = cfg.get("iface")
    uplink_mtu = base_mtu(iface)
    if cfg.get("raw_down_local") and cfg["raw_down_local"] != cfg["local_ip"]:
        down_iface = iface_for_ip(cfg["raw_down_local"])
        if down_iface and down_iface != iface:
            uplink_mtu = min(uplink_mtu, base_mtu(down_iface))
    mtu = max(576, uplink_mtu - overhead)
    corecfg = {
        "role": cfg.get("role"),
        "transport": transport,
        "obfs": obfs,
        "tun_name": name,
        "tun_addr": cfg["tunnel_ip"],
        "mtu": mtu,
        "crypto": {"enabled": crypto_on, "psk": cfg.get("psk", ""), "cipher": cipher},
    }
    if cfg.get("tuning"):
        corecfg["tuning"] = cfg["tuning"]
    for _k, _carriers in BUF_KNOBS:
        _v = int(cfg.get(_k) or 0)
        if _v and transport in _carriers:
            corecfg[_k] = _v
    if bool(cfg.get("cover")):
        corecfg["cover"] = True
        corecfg["cover_sni"] = cfg["cover_sni"]
    corecfg["status_path"] = _cfg_path(name, ".status")
    if transport == "raw" and str(cfg.get("role")) == "server" and cfg.get("peer_src_ips"):
        corecfg["peer_src_ips"] = cfg["peer_src_ips"]
    if transport == "raw":
        if cfg.get("raw_down_local"):
            corecfg.update(raw_down_local=cfg["raw_down_local"], raw_down_peer=cfg["raw_down_peer"])
            if cfg["role"] == "server":
                corecfg["peer"] = cfg["remote_ip"]
        corecfg["raw_profile"] = raw_profile
        if raw_down != raw_profile:
            corecfg["raw_profile_down"] = raw_down
        for key in ("raw_gre_ptype", "raw_gre_ptype_down", "raw_proto", "raw_port"):
            if cfg.get(key):
                corecfg[key] = cfg[key]
        if cfg.get("raw_sport_random"):
            corecfg["raw_sport_random"] = True
        elif cfg.get("raw_sport"):
            corecfg["raw_sport"] = cfg["raw_sport"]
        for key in ("raw_sport_rotate", "raw_dports", "raw_facade"):
            if cfg.get(key):
                corecfg[key] = cfg[key]
    if cfg.get("sport_lo"):
        corecfg["sport_lo"], corecfg["sport_hi"] = cfg["sport_lo"], cfg["sport_hi"]
    if cfg.get("port_tries"):
        corecfg["port_tries"] = cfg["port_tries"]
    if cfg.get("workers") and not bool(cfg.get("fec")):
        corecfg["workers"] = cfg["workers"]
    if transport == "ws":
        if cfg.get("ws_host") and str(cfg.get("role")) == "client":
            corecfg["ws_host"] = str(cfg["ws_host"])
        if cfg.get("ws_path"):
            corecfg["ws_path"] = str(cfg["ws_path"])
        cdn = cfg.get("cdn_carrier")
        if cdn:
            corecfg["cdn_carrier"] = cdn
        for key in _FLOW_RANGES:
            if key in cfg:
                corecfg[key] = cfg[key]
        if cfg.get("http_direct_return"):
            origin = cfg["local_ip"] if cfg["role"] == "server" else cfg["remote_ip"]
            corecfg["http_direct_origin"] = f"{origin}:{cfg['port']}"
            if "cdn_uplink" in cfg:
                corecfg.update(cdn_uplink=cfg["cdn_uplink"], cdn_downlink=cfg["cdn_downlink"])
            if "cdn_download_mode" in cfg:
                corecfg["cdn_download_mode"] = cfg["cdn_download_mode"]
            if cfg.get("http_direct_upload"):
                corecfg["http_direct_upload"] = True

        if bool(cfg.get("ws_tls")) and cfg.get("role") == "client":
            corecfg["ws_tls"] = True
            if bool(cfg.get("sni_split")):
                corecfg["sni_split"] = True
                if cfg.get("split_pos"):
                    corecfg["split_pos"] = cfg["split_pos"]
                if cfg.get("sni_mode"):
                    corecfg["sni_mode"] = cfg["sni_mode"]
                    if cfg.get("split_ttl"):
                        corecfg["split_ttl"] = cfg["split_ttl"]
            if cfg.get("ws_ech"):
                corecfg["ws_ech"] = cfg["ws_ech"]
            ca = str(cfg.get("ws_ca") or "").strip()
            if ca:
                corecfg["ws_ca"] = ca
            if cfg.get("ws_edge_ips"):
                corecfg["ws_edge_ips"] = cfg["ws_edge_ips"]
                corecfg["ws_edge_snis"] = cfg["ws_edge_snis"]
                if cfg.get("ws_edge_ip_groups"):
                    corecfg["ws_edge_ip_groups"] = dict(cfg["ws_edge_ip_groups"])
                corecfg["ws_rotate_secs"] = cfg["ws_rotate_secs"]
        if bool(cfg.get("ws_port_roll")):
            corecfg["ws_port_roll"] = True
        if cfg.get("role") == "server" and cfg.get("srv_cert"):
            corecfg["srv_cert"] = cfg["srv_cert"]
            corecfg["srv_key"] = cfg["srv_key"]
            if cfg.get("srv_ech_key"):
                corecfg["srv_ech_key"] = cfg["srv_ech_key"]
                corecfg["srv_ech_conf"] = cfg["srv_ech_conf"]
    if transport in ("udp", "raw") and bool(cfg.get("fec")):
        corecfg["fec"] = True
        corecfg["fec_data"] = cfg["fec_data"]
        corecfg["fec_parity"] = cfg["fec_parity"]
    if bool(cfg.get("gso")):
        corecfg["gso"] = True
    if transport in ("raw", "tcp", "ws") and cfg.get("role") == "client" and bool(cfg.get("fake_desync")):
        corecfg["fake_desync"] = True
        corecfg["fake_count"] = cfg["fake_count"]
        corecfg["fake_mode"] = cfg["fake_mode"]
        if not (transport == "raw" and cfg["fake_mode"] == "badsum"):
            corecfg["fake_ttl"] = cfg["fake_ttl"]
    if transport in ("udp", "tcp", "raw") and str(cfg.get("role")) == "client":
        ordered = _ordered_pool(str(cfg.get("remote_ip") or ""), cfg.get("peer_ips"))
        if len(ordered) >= 2:
            corecfg["peer_ips"] = [f"{ip}:{int(cfg['port'])}" if transport in ("udp", "tcp") else ip for ip in ordered]
            corecfg["peer_rotate_secs"] = cfg["peer_rotate_secs"]
        sord = _ordered_pool(str(cfg.get("local_ip") or ""), cfg.get("src_ips"))
        if len(sord) >= 2:
            sord = _live_local(name, "src_ips", sord)
            if len(sord) >= 2:
                corecfg["src_ips"] = sord
                corecfg.setdefault("peer_rotate_secs", cfg["peer_rotate_secs"])
    if cfg.get("role") == "server":
        lip = cfg["local_ip"]
        pooled = bool(cfg.get("pool_listen"))
        pool_ips = []
        if pooled and transport in ("udp", "tcp"):
            pool_ips = _live_local(name, "listen_ips",
                                   [str(x).strip() for x in (cfg.get("listen_ips") or []) if str(x).strip()])
        if pool_ips:
            port = int(cfg["port"])
            corecfg["listen"] = f"{pool_ips[0]}:{port}"
            corecfg["listen_ips"] = [f"{ip}:{port}" for ip in pool_ips]
        elif transport == "raw":
            corecfg["listen"] = "0.0.0.0" if pooled else lip
        else:
            corecfg["listen"] = f"{lip}:{int(cfg['port'])}"
    else:
        if transport == "raw":
            corecfg["peer"] = cfg["remote_ip"]
        else:
            dial, dport = cfg["remote_ip"], int(cfg["port"])
            edge = str(cfg.get("edge_ip") or "").strip()
            if transport == "ws" and edge:
                h, sep, p = edge.rpartition(":")
                if sep:
                    dial, dport = h, int(p)
                else:
                    dial, dport = edge, (443 if bool(cfg.get("ws_tls")) else 80)
            corecfg["peer"] = f"{dial}:{dport}"
        lip = str(cfg.get("local_ip") or "").strip()
        if lip:
            corecfg["bind_ip"] = lip
    return corecfg


def _core_unit(name):
    return "tnl-cor-" + name


def _core_last_error(name):
    return _unit_last_error(_core_unit(name))


def _unit_last_error(unit):
    args = ["journalctl", "-u", unit, "-n", "40", "--no-pager", "-o", "cat"]
    _, inv, _ = run(["systemctl", "show", "-p", "InvocationID", "--value", unit], timeout=10)
    inv = inv.strip()
    if inv:
        args.append("_SYSTEMD_INVOCATION_ID=" + inv)
    rc, out, _ = run(args, timeout=10)
    if rc != 0 or not out:
        return ""
    tag = "tnl-core: fatal: "
    for ln in reversed(out.splitlines()):
        i = ln.find(tag)
        if i >= 0:
            msg = ln[i + len(tag):].strip()
            if msg:
                return msg[:300]
    return ""


def _netdev_exists(name):
    return bool(name) and os.path.exists("/sys/class/net/" + name)


def _master_of(name):
    try:
        return os.path.basename(os.readlink("/sys/class/net/%s/master" % name))
    except OSError:
        return ""


def _netdev_missing_reason(name, ttype):
    if _netdev_exists(name):
        return ""
    if ttype == "core":
        if _core_alive(name):
            return "core is up but iface %s has not appeared yet" % name
        why = _core_last_error(name)
        if why:
            return "core did not come up: " + why
        return "core did not come up (no iface)"
    need = {"vxlan": "vxlan", "gre": "ip_gre", "sit": "sit", "ipip": "ipip",
            "l2tpv3": "l2tp_eth", "fou": "fou and ipip", "ipsec": "xfrm_interface"}.get(ttype, ttype)
    return "iface %s not created: %s is missing on this node" % (name, need)


def _core_running(name):
    return _unit_running(_core_unit(name))


def _unit_running(unit):
    _, out, _ = run(["systemctl", "is-active", unit], timeout=10)
    return out.strip() in ("active", "activating")


def _core_alive(name):
    return _unit_alive(_core_unit(name))


def _unit_show(unit, *props):
    _, out, _ = run(["systemctl", "show", unit] + [a for p in props for a in ("-p", p)], timeout=10)
    return dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)


def _unit_alive(unit):
    st = _unit_show(unit, "ActiveState", "SubState", "NRestarts")
    return (st.get("ActiveState") in ("active", "activating") and st.get("SubState") != "auto-restart"
            and st.get("NRestarts", "0") == "0")


def _cfg_path(name, suffix=""):
    return os.path.join(CORE_DIR, name, "core" + suffix)


_tmp_seq = itertools.count(1)


def _atomic_write_json(path, obj):
    d, base = os.path.split(path)
    tmp = os.path.join(d, ".%s.%d.tmp" % (base, next(_tmp_seq)))
    try:
        with open(tmp, "w") as f:
            json.dump(obj, f)
        os.replace(tmp, path)
    except OSError as e:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return str(e)
    return None


def _core_status_paths(name):
    base = _cfg_path(name, ".status")
    return (base, base + ".tmp", base + ".verdict", base + ".verdict.taken",
            base + ".select", base + ".select.taken", base + ".echcmd")


def _read_core_cfg(name):
    try:
        with open(_cfg_path(name, ".json")) as f:
            cc = json.load(f)
    except (OSError, ValueError):
        return {}
    return cc if isinstance(cc, dict) else {}


def _is_ws_pool(name):
    cc = _read_core_cfg(name)
    return bool(cc.get("ws_edge_ips"))


def _is_ws_single(name):
    cc = _read_core_cfg(name)
    return bool(cc.get("ws_host")) and not cc.get("ws_edge_ips")


def _is_peer_pool(name):
    cc = _read_core_cfg(name)
    return bool(cc.get("peer_ips") or cc.get("src_ips"))


def build_core(cfg):
    _ensure_core()
    _write_core_json(cfg["name"], _core_config(cfg))
    return _core_relaunch(cfg)


def _write_core_json(name, corecfg):
    os.makedirs(os.path.dirname(_cfg_path(name)), mode=0o700, exist_ok=True)
    _write_json_durable(_cfg_path(name, ".json"), corecfg)


CORE_UNIT_PROPS = (
    "Restart=always", "RestartSec=3", "NoNewPrivileges=yes",
    "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE",
    "ProtectSystem=strict", "ReadOnlyPaths=/run", "ProtectHome=yes", "PrivateTmp=yes",
    "ProtectKernelTunables=yes", "ProtectControlGroups=yes",
    "PrivateDevices=yes", "BindPaths=/dev/net/tun", "DeviceAllow=/dev/net/tun rw",
    "InaccessiblePaths=-/dev/shm -/dev/mqueue",
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_PACKET",
    "LockPersonality=yes", "MemoryDenyWriteExecute=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes",
    "SystemCallArchitectures=native",
)


def _core_unit_props(name):
    return CORE_UNIT_PROPS + ("TemporaryFileSystem=%s:ro" % CONFIG_DIR, "BindReadOnlyPaths=" + CORE_BIN,
                              "BindPaths=" + os.path.dirname(_cfg_path(name)), "ReadWritePaths=" + XTABLES_LOCK)


def _core_relaunch(cfg):
    name = cfg["name"]
    unit = _core_unit(name)
    run(["systemctl", "stop", unit])
    run(["systemctl", "reset-failed", unit])
    _sweep_owned_rules(name)
    if cfg.get("conntrack_bypass"):
        _install_rules(cfg, _ct_bypass_rules(cfg), "conntrack bypass installed")
    _install_rules(cfg, _split_rx_rules(cfg), "split raw profile, inbound protocol admitted")
    for p in _core_status_paths(name):
        try:
            os.remove(p)
        except OSError:
            pass
    open(XTABLES_LOCK, "a").close()
    must(["systemd-run", "--unit", unit, "--collect"] + [a for p in _core_unit_props(name) for a in ("-p", p)] +
         [CORE_BIN, "--config", _cfg_path(name, ".json")])
    for _ in range(80):
        if _netdev_exists(name):
            return True
        time.sleep(0.1)
    return False


RULE_OWNER_PREFIX = "tnl:"


def _sweep_owned_rules(name):
    if not NAME_RE.match(name or ""):
        return 0
    tag = '--comment "%s%s"' % (RULE_OWNER_PREFIX, name)
    removed = 0
    for ipt in ("iptables", "ip6tables"):
        for table in ("filter", "raw", "mangle", "nat"):
            try:
                out = subprocess.run([ipt + "-save", "-t", table],
                                     capture_output=True, text=True, timeout=10)
            except (OSError, subprocess.SubprocessError):
                continue
            if out.returncode != 0:
                continue
            for line in out.stdout.splitlines():
                if not line.startswith("-A ") or tag not in line:
                    continue
                try:
                    args = shlex.split(line)
                except ValueError:
                    continue
                args[0] = "-D"
                _ipt(table, args, ipt)
                removed += 1
    if removed:
        logline("%s: swept %d orphaned firewall rule(s) tagged %s%s" % (name, removed, RULE_OWNER_PREFIX, name))
    return removed


def _core_stop(name):
    unit = _core_unit(name)
    run(["systemctl", "stop", unit])
    run(["systemctl", "reset-failed", unit])
    _sweep_owned_rules(name)
    for p in _core_status_paths(name):
        try:
            os.remove(p)
        except OSError:
            pass


def _core_teardown(cfg):
    name = cfg.get("name", "")
    if not NAME_RE.match(name):
        return
    _core_stop(name)
    for rm, p in ((os.remove, _cfg_path(name, ".json")), (os.rmdir, os.path.dirname(_cfg_path(name)))):
        try:
            rm(p)
        except OSError:
            pass


def _set_link_state(cfg, enabled):
    name = cfg.get("name", "")
    if not NAME_RE.match(name):
        raise ValueError("bad name")
    if cfg.get("type") == "core":
        if enabled:
            if not build_core(cfg):
                why = _netdev_missing_reason(name, "core")
                _core_stop(name)
                raise RuntimeError(why or ("core %s did not come up" % name))
        else:
            _core_stop(name)
            if _core_running(name):
                raise RuntimeError("core unit %s still running after stop" % name)
    elif cfg.get("type") == "portfw":
        if not enabled:
            teardown_config(cfg)
            return
        try:
            build_portfw(cfg)
        except Exception:
            teardown_config(cfg)
            raise
    else:
        must(["ip", "link", "set", name, "up" if enabled else "down"])


def _pf_match(cfg, iface, proto, lp):
    m = ["-i", iface, "-p", proto, "--dport", lp]
    lip = cfg.get("listen_ip") or ""
    if is_ipv4(lip):
        m += ["-d", lip]
    return m


def _pf_dnat(cfg, iface, proto, lp, ip, dp):
    return _pf_match(cfg, iface, proto, lp) + ["-j", "DNAT", "--to-destination", "%s:%s" % (ip, dp)]


def _pf_masq(cfg, proto, ip, dp, lp):
    m = ["-d", ip, "-p", proto, "--dport", dp, "-m", "conntrack", "--ctstate", "DNAT"]
    lip = cfg.get("listen_ip") or ""
    if is_ipv4(lip):
        m += ["--ctorigdst", lip]
    return m + ["--ctorigdstport", lp, "-j", "MASQUERADE"]


def _pf_acct_rules(cfg):
    lp, nm = str(cfg.get("listen_port", "")), cfg.get("name", "")
    if not (lp.isdigit() and NAME_RE.match(nm)):
        return []
    scope = []
    iface = cfg.get("iface") or ""
    if IFACE_RE.match(iface):
        scope = ["-i", iface]
    ct = ["-m", "conntrack"]
    lip = cfg.get("listen_ip") or ""
    if is_ipv4(lip):
        ct += ["--ctorigdst", lip]
    ct += ["--ctorigdstport", lp]
    out = []
    for dirn, ctdir in (("in", "ORIGINAL"), ("out", "REPLY")):
        out.append(scope + ct + ["--ctdir", ctdir, "-m", "comment", "--comment",
                                 f"pfacct:{nm}:{dirn}", "-j", "RETURN"])
    return out


def _ct_pressure():
    try:
        with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
            c = int(f.read().strip())
        with open("/proc/sys/net/netfilter/nf_conntrack_max") as f:
            m = int(f.read().strip())
    except (OSError, ValueError):
        return None
    if m <= 0:
        return None
    return {"count": c, "max": m}


def _ct_bypass_peers(cfg):
    out = []
    for v in ([cfg.get("remote_ip"), cfg.get("raw_down_peer")] + list(cfg.get("peer_ips") or [])
              + list(cfg.get("peer_src_ips") or [])):
        ip = str(v or "").split(":")[0].strip()
        if is_ipv4(ip) and ip not in out:
            out.append(ip)
    return out


def _raw_pair(cfg):
    up = str(cfg.get("raw_profile") or "bare").strip().lower()
    return up, str(cfg.get("raw_profile_down") or up).strip().lower()


def _raw_rule_tag(cfg):
    name = cfg.get("name", "")
    if (not NAME_RE.match(name or "") or cfg.get("type") != "core"
            or str(cfg.get("transport") or "").lower() != "raw"):
        return None
    return ["-m", "comment", "--comment", RULE_OWNER_PREFIX + name]


def _fixed_raw_legs(cfg):
    up, down = _raw_pair(cfg)
    upload = (cfg["local_ip"], cfg["remote_ip"], up)
    download = (cfg["raw_down_local"], cfg["raw_down_peer"], down)
    return (upload, download) if cfg["role"] == "client" else (download, upload)


def _ct_bypass_rules(cfg):
    tag = _raw_rule_tag(cfg)
    if tag is None:
        return []
    if cfg.get("raw_down_local"):
        (src, dst, tx), (local, peer, rx) = _fixed_raw_legs(cfg)
        out = []
        if tx in PORTED_RAW_PROFILES:
            out.append(("raw", "OUTPUT", ["-s", src, "-d", dst, "-p", tx] + tag + ["-j", "NOTRACK"]))
        if rx in PORTED_RAW_PROFILES:
            match = ["-s", peer, "-d", local, "-p", rx] + tag
            out.extend((("filter", "INPUT", match + ["-j", "ACCEPT"]),
                        ("raw", "PREROUTING", match + ["-j", "NOTRACK"])))
        return out
    profs = [p for p in dict.fromkeys(_raw_pair(cfg)) if p in PORTED_RAW_PROFILES]
    out = []
    for ip in _ct_bypass_peers(cfg):
        for prof in profs:
            out.append(("filter", "INPUT", ["-s", ip, "-p", prof] + tag + ["-j", "ACCEPT"]))
            out.append(("raw", "OUTPUT", ["-d", ip, "-p", prof] + tag + ["-j", "NOTRACK"]))
            out.append(("raw", "PREROUTING", ["-s", ip, "-p", prof] + tag + ["-j", "NOTRACK"]))
    return out


def _split_rx_rules(cfg):
    tag = _raw_rule_tag(cfg)
    up, down = _raw_pair(cfg)
    if tag is None or (down == up and not cfg.get("raw_down_local")):
        return []
    rx = down if str(cfg.get("role")) == "client" else up
    num = (rx == "bare" and cfg.get("raw_proto")) or RAW_PROTO_NUM.get(rx, 0)
    if not num:
        return []
    if cfg.get("raw_down_local"):
        if cfg.get("conntrack_bypass") and rx in PORTED_RAW_PROFILES:
            return []
        _, (local, peer, _) = _fixed_raw_legs(cfg)
        return [("filter", "INPUT", ["-s", peer, "-d", local, "-p", str(num)] + tag + ["-j", "ACCEPT"])]
    return [("filter", "INPUT", ["-s", ip, "-p", str(num)] + tag + ["-j", "ACCEPT"]) for ip in _ct_bypass_peers(cfg)]


def _install_rules(cfg, rules, what):
    for table, chain, rule in rules:
        _ipt_ins_missing(table, chain, rule)
    if rules:
        logline("%s: %s for %s (%d rule(s), owner %s%s)"
                % (cfg.get("name"), what, ", ".join(_ct_bypass_peers(cfg)), len(rules),
                   RULE_OWNER_PREFIX, cfg.get("name")))


IPT_WAIT = "5"
IPT_NO_RULE = 1


def _ipt(table, args, ipt="iptables"):
    return run([ipt, "-w", IPT_WAIT, "-t", table] + args)


def _ipt_must(table, args):
    rc, out, err = _ipt(table, args)
    if rc != 0:
        raise RuntimeError((err or out or ("rc=" + str(rc))).strip()
                           + "  [" + " ".join(["iptables", "-t", table] + args) + "]")


def _ipt_has(table, chain, rule, ipt="iptables"):
    rc, _, _ = _ipt(table, ["-C", chain] + rule, ipt)
    return True if rc == 0 else (False if rc == IPT_NO_RULE else None)


def _ipt_add_missing(table, chain, rule):
    if _ipt_has(table, chain, rule) is not True:
        _ipt(table, ["-A", chain] + rule)


def _ipt_ins_missing(table, chain, rule, ipt="iptables"):
    if _ipt_has(table, chain, rule, ipt) is not True:
        _ipt(table, ["-I", chain, "1"] + rule, ipt)


def _ipt_del_all(table, chain, rule, ipt="iptables"):
    for _ in range(64):
        if _ipt_has(table, chain, rule, ipt) is not True:
            break
        _ipt(table, ["-D", chain] + rule, ipt)


def _pf_acct_build(cfg):
    _ipt("mangle", ["-N", "PFACCT"])
    _ipt_add_missing("mangle", "PREROUTING", ["-j", "PFACCT"])
    for r in _pf_acct_rules(cfg):
        _ipt_add_missing("mangle", "PFACCT", r)


def _pf_acct_teardown(cfg):
    for r in _pf_acct_rules(cfg):
        _ipt_del_all("mangle", "PFACCT", r)


def _read_pf_net(cfgs):
    names = {c.get("name") for c in cfgs if c.get("type") == "portfw" and c.get("name")}
    if not names:
        return {}
    rc, out, _ = run(["iptables-save", "-c", "-t", "mangle"])
    if rc != 0:
        return {}
    res = {}
    for line in out.splitlines():
        if "pfacct:" not in line:
            continue
        mb = re.match(r"\[(\d+):(\d+)\]", line)
        mc = re.search(r"pfacct:([A-Za-z0-9_.-]+):(in|out)", line)
        if not (mb and mc) or mc.group(1) not in names:
            continue
        e = res.setdefault(mc.group(1), [0, 0])
        e[0 if mc.group(2) == "in" else 1] += int(mb.group(2))
    return res


def build_portfw(cfg):
    iface = cfg["iface"]
    lp, dp = str(cfg["listen_port"]), str(cfg["dst_port"])
    ips = cfg["dst_ips"]
    enable_ip_forward()
    active = ips[cfg["current_index"]]
    for proto in ("tcp", "udp"):
        for ip in ips:
            _ipt_del_all("nat", "PREROUTING", _pf_dnat(cfg, iface, proto, lp, ip, dp))
            _ipt_del_all("nat", "POSTROUTING", _pf_masq(cfg, proto, ip, dp, lp))
        _ipt_must("nat", ["-A", "PREROUTING"] + _pf_dnat(cfg, iface, proto, lp, active, dp))
        _ipt_must("nat", ["-A", "POSTROUTING"] + _pf_masq(cfg, proto, active, dp, lp))
    _pf_acct_build(cfg)


_PF_RUNTIME = ("current_index", "last_switch")


def _pf_swap(new, old=None):
    if old and any(old.get(k) != new.get(k) for k in set(old) | set(new) if k not in _PF_RUNTIME):
        teardown_config(old)
    try:
        build_portfw(new)
    except Exception as e:
        teardown_config(new)
        if old:
            try:
                build_portfw(old)
            except Exception as e2:
                raise RuntimeError(f"{e}; restoring the previous forward also failed: {e2}") from None
        raise
    write_config(new["name"], new)


def apply_config(cfg):
    t = cfg.get("type")
    if t == "vxlan":
        build_vxlan(cfg)
    elif t == "gre":
        build_gre(cfg)
    elif t == "sit":
        build_sit(cfg)
    elif t == "ipip":
        build_ipip(cfg)
    elif t == "l2tpv3":
        build_l2tp(cfg)
    elif t == "fou":
        build_fou(cfg)
    elif t == "ipsec":
        build_ipsec(cfg)
    elif t == "core":
        if not cfg.get("enabled", True):
            _set_link_state(cfg, False)
            return
        build_core(cfg)
    elif t == "portfw":
        if cfg.get("enabled", True):
            build_portfw(cfg)
    if t not in ("portfw", "core") and not cfg.get("enabled", True):
        _set_link_state(cfg, False)


def teardown_config(cfg):
    ttype, name = cfg.get("type"), cfg.get("name", "")
    if not NAME_RE.match(name):
        return
    if ttype in ("vxlan", "gre", "sit", "ipip"):
        run(["ip", "link", "del", name])
    elif ttype == "l2tpv3":
        _l2tp_clear(cfg)
    elif ttype == "fou":
        run(["ip", "link", "del", name])
        port = int(cfg["port"])
        if not any(c.get("name") != name and c.get("type") == "fou" and int(c["port"]) == port for c in raw_configs()):
            run(["ip", "fou", "del", "port", str(port), "ipproto", "4"])
    elif ttype == "ipsec":
        _ipsec_clear(cfg)
    elif ttype == "core":
        _core_teardown(cfg)
    elif ttype == "portfw":
        _pf_acct_teardown(cfg)
        iface, lp, dp = cfg["iface"], str(cfg["listen_port"]), str(cfg["dst_port"])
        for proto in ("tcp", "udp"):
            for ip in cfg["dst_ips"]:
                _ipt_del_all("nat", "PREROUTING", _pf_dnat(cfg, iface, proto, lp, ip, dp))
                _ipt_del_all("nat", "POSTROUTING", _pf_masq(cfg, proto, ip, dp, lp))


def apply_all():
    for cfg in raw_configs():
        ifc = cfg.get("iface")
        if ifc and not _netdev_exists(ifc):
            want = iface_for_ip(cfg.get("listen_ip") or cfg.get("local_ip") or "")
            if want and IFACE_RE.match(want) and want != ifc:
                cfg["iface"] = want
                write_config(cfg["name"], cfg)
                logline(f"self-healed iface of {cfg['name']} -> {want}")
        try:
            apply_config(cfg)
        except Exception as e:
            logline(f"apply {cfg.get('name')} failed: {e}")


def rotate_once():
    now = int(time.time())
    for cfg in raw_configs():
        if cfg.get("type") != "portfw" or not cfg.get("enabled", True):
            continue
        interval = cfg["switch_interval"]
        ips = cfg["dst_ips"]
        if interval <= 0 or len(ips) < 2:
            continue
        if now - int(cfg.get("last_switch", 0) or 0) < interval:
            continue
        nxt = {**cfg, "current_index": (int(cfg.get("current_index", 0) or 0) + 1) % len(ips), "last_switch": now}
        try:
            _pf_swap(nxt, cfg)
        except Exception as e:
            write_config(cfg["name"], {**cfg, "last_switch": now})
            logline(f"rotate {cfg['name']} failed: {e}")
            continue
        logline(f"rotated {cfg['name']} -> index {nxt['current_index']}")


def rotation_loop():
    while True:
        time.sleep(30)
        try:
            with _apply_lock:
                if _restart_pending.is_set():
                    continue
                rotate_once()
                _direction_resume()
        except Exception as e:
            logline(f"rotate loop: {e}")


def peer_of(tunnel_ip):
    addr = tunnel_ip.split("/")[0]
    net = ipaddress.ip_network(tunnel_ip, strict=False)
    mine = int(ipaddress.ip_address(addr)) - int(net.network_address)
    return str(net.network_address + (3 - mine))


PROBE_PORT = 9
PROBE_WAIT = 0.8
PROBE_COUNT = 20
PROBE_MIN_PCT = 15
SWEEP_SLOW = 3.0
SWEEP_FAST = 1.0
RED_SWEEPS = 2
_SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
_ANSWERED = (0, errno.ECONNREFUSED)
_PENDING = (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY)


def tun_probe(iface, tunnel_ip, ttype):
    self_ip = tunnel_ip.split("/")[0]
    peer = peer_of(tunnel_ip)
    fam = socket.AF_INET6 if ttype == "sit" else socket.AF_INET
    hits = sent = 0
    best = None

    def faster(prev, secs):
        ms = round(secs * 1000, 1)
        return ms if prev is None else min(prev, ms)

    waiting = {}
    for _ in range(PROBE_COUNT):
        try:
            s = socket.socket(fam, socket.SOCK_STREAM)
        except OSError:
            break
        try:
            s.setblocking(False)
            s.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE, iface.encode() + b"\x00")
            s.bind((self_ip, 0))
            t0 = time.monotonic()
            err = s.connect_ex((peer, PROBE_PORT))
        except OSError:
            s.close()
            break
        if err in _ANSWERED:
            sent += 1
            hits += 1
            best = faster(best, time.monotonic() - t0)
            s.close()
        elif err in _PENDING:
            sent += 1
            waiting[s] = t0
        else:
            s.close()

    if sent * 2 < PROBE_COUNT:
        for s in waiting:
            s.close()
        return 0, 0, None

    deadline = time.monotonic() + PROBE_WAIT
    while waiting:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        try:
            ready = select.select([], list(waiting), [], left)[1]
        except OSError:
            break
        if not ready:
            break
        now = time.monotonic()
        for s in ready:
            t0 = waiting.pop(s, None)
            try:
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) in _ANSWERED:
                    hits += 1
                    best = faster(best, now - t0)
            except OSError:
                pass
            s.close()
    for s in waiting:
        s.close()
    return hits, sent, best


def probe_min_pct(cfg):
    return cfg.get("probe_min_pct", PROBE_MIN_PCT)


def carrying(hits, sent, pct):
    return hits * 100 >= sent * pct


def probe_verdict(cfg):
    hits, sent, rtt = tun_probe(cfg["name"], cfg["tunnel_ip"], cfg.get("type"))
    if not sent:
        return None, None, None
    return carrying(hits, sent, probe_min_pct(cfg)), rtt, round((sent - hits) * 100.0 / sent, 1)


RTM_NEWROUTE, RTM_GETROUTE, RTA_DST, RTA_SRC, RTA_OIF = 24, 26, 1, 2, 4


def _rta(kind, data):
    return struct.pack("HH", 4 + len(data), kind) + data + b"\0" * (-len(data) % 4)


def route_leak(cfg):
    tip, ttype = cfg["tunnel_ip"], cfg.get("type")
    fam = socket.AF_INET6 if ttype == "sit" else socket.AF_INET
    dst = socket.inet_pton(fam, peer_of(tip))
    src = socket.inet_pton(fam, tip.split("/")[0])
    body = struct.pack("BBBBBBBBI", fam, len(dst) * 8, len(src) * 8, 0, 0, 0, 0, 0, 0) + _rta(RTA_DST, dst) + _rta(RTA_SRC, src)
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as s:
            s.settimeout(5)
            s.send(struct.pack("IHHII", 16 + len(body), RTM_GETROUTE, 1, 1, 0) + body)
            data = s.recv(65536)
    except OSError:
        return ""
    if len(data) < 28 or struct.unpack_from("H", data, 4)[0] != RTM_NEWROUTE:
        return ""
    off, end = 28, min(struct.unpack_from("I", data, 0)[0], len(data))
    while off + 4 <= end:
        ln, kind = struct.unpack_from("HH", data, off)
        if ln < 4:
            break
        if kind == RTA_OIF:
            try:
                dev = socket.if_indextoname(struct.unpack_from("I", data, off + 4)[0])
            except OSError:
                return ""
            return "" if dev == cfg["name"] else dev
        off += (ln + 3) & ~3
    return ""


_verdict_lock = threading.Lock()
_verdict = {}


def settle(name, ok):
    with _verdict_lock:
        st = _verdict.setdefault(name, {"pub": None, "bad": 0})
        if ok:
            st["pub"], st["bad"] = True, 0
        else:
            st["bad"] += 1
            if not (st["pub"] is True and st["bad"] < RED_SWEEPS):
                st["pub"] = False
        return st["pub"]


def _condemned(st, kind, key):
    return bool(key) and any(h["key"] == key and h["kind"] == kind and h["state"] != "healthy"
                             for h in st["health"])


def _report_carrying(name, edge):
    st = _read_status(name)
    pair = st["pair"]
    low, high = pair["low"], pair["high"]
    if not edge and not (_condemned(st, pair["low_kind"], low) or _condemned(st, pair["high_kind"], high)):
        return
    err = _atomic_write_json(_cfg_path(name, ".status.verdict"),
                             {"cmd": "ok", "low": low, "high": high})
    carrying = f"{low or '?'} / {high or '?'} are carrying" if low or high else "the path is carrying"
    logline(f"{name}: probe found traffic crossing — told the core {carrying}"
            + (f" [{err}]" if err else ""))


def pool_failover(name, alive, crossed, epoch, session_up, stable):
    cc = _read_core_cfg(name)
    if str(cc.get("role") or "") != "client":
        return
    counted = stable and not crossed
    low, high = "", ""
    if counted:
        pair = _read_status(name)["pair"]
        low, high = pair["low"], pair["high"]
    with _verdict_lock:
        st = _verdict.setdefault(name, {"pub": None, "bad": 0})
        was_red, st["red"] = st.get("red", False), alive is False
        if crossed:
            st["on"], st["onbad"] = None, 0
        elif counted:
            if st.get("on") != (low, high):
                st["on"], st["onbad"] = (low, high), 0
            st["onbad"] += 1
        onbad = st.get("onbad", 0)
    if alive is not False:
        if crossed and session_up:
            _report_carrying(name, was_red and alive is True)
        return
    if not counted or onbad < RED_SWEEPS:
        return
    if not (low or high) and cc.get("transport") == "ws" and not cc.get("ws_port_roll"):
        return
    err = _atomic_write_json(_cfg_path(name, ".status.verdict"),
                             {"cmd": "fail", "low": low, "high": high, "epoch": epoch})
    asked = (f"fail {low or '?'} / {high or '?'}" if low or high
             else "spend a free step — this tunnel has no endpoint to burn")
    logline(f"{name}: probe found nothing crossing — asked the core to {asked}"
            + (f" [{err}]" if err else ""))


def _verdict_forget(name):
    with _verdict_lock:
        _verdict.pop(name, None)


def _prune_iface_state(names):
    with _verdict_lock:
        for nm in [n for n in _verdict if n not in names]:
            _verdict.pop(nm, None)


PF_DEAD_ERRNOS = (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN, errno.ENETDOWN,
                  errno.ECONNABORTED, errno.ECONNRESET)


def _pf_reachable(ip, port):
    try:
        socket.create_connection((ip, int(port)), timeout=2).close()
        return True
    except ConnectionRefusedError:
        return True
    except socket.timeout:
        return None
    except OSError as e:
        return False if e.errno in PF_DEAD_ERRNOS else None


def health_of(cfg):
    ttype, name = cfg.get("type"), cfg.get("name", "")
    if ttype == "portfw":
        iface, lp, dp = cfg["iface"], str(cfg["listen_port"]), str(cfg["dst_port"])
        active = cfg["dst_ips"][cfg["current_index"]]
        if not cfg.get("enabled", True):
            return {"active": active, "rule": False, "reachable": None, "up": False}
        rule = True
        for proto in ("tcp", "udp"):
            got = _ipt_has("nat", "PREROUTING", _pf_dnat(cfg, iface, proto, lp, active, dp))
            if got is not True:
                rule = got
                break
        return {"active": active, "rule": rule, "reachable": _pf_reachable(active, dp), "up": rule}
    up = _netdev_exists(name)
    if not up:
        _verdict_forget(name)
    alive, rtt, loss, crossed, leak = None, None, None, None, ""
    if up:
        before = _read_status(name)
        crossed, rtt, loss = probe_verdict(cfg)
        if crossed is not None:
            alive = settle(name, crossed)
            after = _read_status(name)
            pool_failover(name, alive, crossed, before["epoch"], before["ready"] and after["ready"],
                          after["epoch"] == before["epoch"])
            leak = route_leak(cfg)
            if leak:
                alive = False
    return {"up": up, "alive": alive, "dead": alive is False, "rtt_ms": rtt, "loss_pct": loss,
            "crossed": crossed, "leak": leak}


def _cpu_snap():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    idle = v[3] + (v[4] if len(v) > 4 else 0)
    return sum(v), idle


_cpu_prev = None
_cpu_last = 0.0
_cpu_lock = threading.Lock()


def _cpu_pct():
    global _cpu_prev, _cpu_last
    with _cpu_lock:
        cur = _cpu_snap()
        prev = _cpu_prev
        if prev is None:
            time.sleep(0.1)
            prev, cur = cur, _cpu_snap()
        elif cur[0] - prev[0] <= 0:
            return _cpu_last
        _cpu_prev = cur
        t2, i2 = cur
        t1, i1 = prev
        dt = t2 - t1
        if dt <= 0:
            return _cpu_last
        _cpu_last = round((1 - (i2 - i1) / dt) * 100, 1)
        return _cpu_last


def _read_os():
    with open("/etc/os-release") as f:
        for line in f:
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    return None


def _proc_net_dev():
    out = {}
    with open("/proc/net/dev") as f:
        for line in f:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            cols = rest.split()
            try:
                out[name.strip()] = [int(cols[0]), int(cols[8])]
            except (IndexError, ValueError):
                continue
    return out


def _read_net(cfgs):
    raw = _proc_net_dev()
    net = {}
    for c in cfgs:
        t, nm = c.get("type"), c.get("name")
        if t == "portfw" or not nm:
            continue
        v = raw.get(nm)
        if v:
            net[nm] = v
    routes, errors = _direction_report
    for rid, plan in routes.items():
        name = plan["name"]
        if plan["role"] == "entry" and rid not in errors and name in raw:
            net[name] = raw[name]
    trx = ttx = 0
    seen = False
    ifs = list_ifaces()
    for ifn in ifs:
        if _master_of(ifn) in ifs:
            continue
        v = raw.get(ifn)
        if v:
            trx += v[0]
            ttx += v[1]
            seen = True
    if seen:
        net["_node"] = [trx, ttx]
    return net


def read_stats():
    st = {"cpus": os.cpu_count()}
    try:
        with open("/proc/uptime") as f:
            st["uptime"] = int(float(f.read().split()[0]))
    except Exception:
        pass
    try:
        with open("/proc/loadavg") as f:
            st["load"] = f.read().split()[:3]
    except Exception:
        pass
    try:
        mt = ma = 0
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mt = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    ma = int(line.split()[1])
        st["mem_total_mb"] = mt // 1024
        st["mem_used_mb"] = (mt - ma) // 1024
    except Exception:
        pass
    try:
        st["os"] = _read_os()
    except Exception:
        pass
    try:
        s = os.statvfs("/")
        total = s.f_blocks * s.f_frsize
        avail = s.f_bavail * s.f_frsize
        used = (s.f_blocks - s.f_bfree) * s.f_frsize
        st["disk_total_mb"] = total // (1024 * 1024)
        st["disk_used_mb"] = used // (1024 * 1024)
        st["disk_pct"] = round(used / (used + avail) * 100, 1) if (used + avail) else 0.0
    except Exception:
        pass
    try:
        st["cpu_pct"] = _cpu_pct()
    except Exception:
        pass
    return st


HEALTH_WORKERS = 64
HEALTH_DEADLINE = 12
_health_cache = {}
_health_lock = threading.Lock()
_health_inflight = {}


_sweep_due = {}


def _sweep_gap(res):
    return SWEEP_FAST if (res or {}).get("crossed") is False else SWEEP_SLOW


def _health_harvest(names):
    with _health_lock:
        for nm in names:
            f = _health_inflight.get(nm)
            if f is None or not f.done():
                _health_cache.setdefault(nm, {"up": None})
                continue
            _health_inflight.pop(nm, None)
            try:
                _health_cache[nm] = f.result()
            except Exception:
                _health_cache.setdefault(nm, {"up": None})
            _sweep_due[nm] = time.monotonic() + _sweep_gap(_health_cache.get(nm))
        for nm in [n for n in _health_cache if n not in names]:
            _health_cache.pop(nm, None)


def _health_now(cfg):
    res = health_of(cfg)
    with _health_lock:
        _health_inflight.pop(cfg["name"], None)
        _health_cache[cfg["name"]] = res
        _sweep_due[cfg["name"]] = time.monotonic() + _sweep_gap(res)


def health_refresh_once(ex):
    cfgs = raw_configs()
    names = {c["name"] for c in cfgs}
    _health_harvest(names)
    with _health_lock:
        for store in (_health_inflight, _sweep_due):
            for nm in [n for n in store if n not in names]:
                store.pop(nm, None)
        now = time.monotonic()
        for c in cfgs:
            if c["name"] not in _health_inflight and _sweep_due.get(c["name"], 0.0) <= now:
                _health_inflight[c["name"]] = ex.submit(health_of, c)
        pending = set(_health_inflight.values())
    futures_wait(pending, timeout=HEALTH_DEADLINE)
    _health_harvest(names)
    _prune_iface_state(names)


def health_loop():
    ex = ThreadPoolExecutor(max_workers=HEALTH_WORKERS)
    while True:
        try:
            health_refresh_once(ex)
        except Exception as e:
            logline(f"health loop: {e}")
        time.sleep(SWEEP_FAST)


def _require(d, keys):
    for k in keys:
        if k not in d or d[k] in (None, ""):
            raise ValueError(f"missing field: {k}")


def _req_name(d):
    _require(d, ["name"])
    name = str(d["name"])
    if not NAME_RE.match(name):
        raise ValueError("bad name")
    return name


def _b64_ok(s, cap):
    return len(s) <= cap and bool(re.match(r"^[A-Za-z0-9+/=]+$", s))


def _srv_ech_ok(ek, ec):
    return bool(re.match(r"^[0-9a-fA-F]+$", ek)) and len(ek) <= 256 and _b64_ok(ec, 8192)


def _cert_ok(cert):
    return "BEGIN CERTIFICATE" in cert and len(cert) <= 16384


def _pem_pair_ok(cert, key):
    return _cert_ok(cert) and "BEGIN" in key and len(key) <= 16384


def _self_sha():
    try:
        with open(INSTALLED, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return ""


_SELF_SHA = _self_sha()


REQ_CTR_WINDOW = 4096
REQ_CTR_AHEAD = 60000
_REQ_CTR_MASK = (1 << REQ_CTR_WINDOW) - 1

_req_ctr_lock = threading.Lock()
_req_ctr = 0
_req_seen = 0


def _seed_req_ctr():
    global _req_ctr, _req_seen
    with _req_ctr_lock:
        _req_ctr = int(time.time() * 1000) + REQ_CTR_AHEAD
        _req_seen = _REQ_CTR_MASK


def _accept_ctr(ctr):
    global _req_ctr, _req_seen
    with _req_ctr_lock:
        if ctr > _req_ctr:
            step = ctr - _req_ctr
            _req_seen = 1 if step >= REQ_CTR_WINDOW else ((_req_seen << step) | 1) & _REQ_CTR_MASK
            _req_ctr = ctr
        else:
            bit = _req_ctr - ctr
            if bit >= REQ_CTR_WINDOW or (_req_seen >> bit) & 1:
                return False
            _req_seen |= 1 << bit
    return True


def _sig_msg(method, path, ctr, body_sha, central):
    return "%s\n%s\n%s\n%s\n%s" % (method, path, ctr, body_sha, central)


def _resp_sig_msg(ctr, status, body_sha):
    return "resp\n%s\n%s\n%s" % (ctr, status, body_sha)


def _sig_ok(secret, method, path, ctr, body_sha, central, sig_b64):
    try:
        want = hmac.new(secret.encode("utf-8"),
                        _sig_msg(method, path, ctr, body_sha, central).encode("utf-8"),
                        hashlib.sha256).digest()
        got = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    return hmac.compare_digest(want, got)


def note_central(ip, port, tls):
    global _central_cb
    try:
        p = int(port)
    except (TypeError, ValueError):
        return
    if not (1 <= p <= 65535):
        return
    cb = (ip, p, bool(tls))
    with _central_cb_lock:
        if _central_cb == cb:
            return
        _central_cb = cb
    _conf_put("central_cb", lambda: list(cb))


def _conf_put(key, value):
    with _apply_lock:
        try:
            conf = load_conf()
            want = value()
            if conf.get(key) != want:
                conf[key] = want
                save_conf(conf)
        except Exception as e:
            logline(f"{key} persist: {e}")


def _seed_central_cb():
    global _central_cb
    try:
        cb = load_conf().get("central_cb")
    except Exception:
        return
    if not (isinstance(cb, list) and len(cb) == 3):
        return
    try:
        p = int(cb[1])
    except (TypeError, ValueError):
        return
    if is_ipv4(str(cb[0])) and 1 <= p <= 65535:
        with _central_cb_lock:
            _central_cb = (str(cb[0]), p, bool(cb[2]))


def _take_slot(ip):
    if ip in _trusted_ips and _trusted_sem.acquire(blocking=False):
        return _trusted_sem.release
    with _slot_lock:
        if _open_per_ip.get(ip, 0) >= OPEN_PER_IP or not _open_sem.acquire(blocking=False):
            return None
        _open_per_ip[ip] = _open_per_ip.get(ip, 0) + 1

    def release():
        with _slot_lock:
            n = _open_per_ip.pop(ip) - 1
            if n:
                _open_per_ip[ip] = n
        _open_sem.release()
    return release


def _trust(ip):
    if ip in _trusted_ips or not is_ipv4(ip):
        return
    with _slot_lock:
        if ip in _trusted_ips:
            return
        _trusted_ips.append(ip)
        del _trusted_ips[:-TRUSTED_MAX]
    _conf_put("trusted_ips", lambda: list(_trusted_ips))


def _seed_trusted():
    try:
        ips = load_conf().get("trusted_ips")
    except Exception:
        return
    if isinstance(ips, list):
        _trusted_ips[:] = [ip for ip in ips if isinstance(ip, str) and is_ipv4(ip)][-TRUSTED_MAX:]


def central_origin():
    cb = get_central()
    if not cb:
        return ""
    return "%s://%s:%d" % ("https" if cb[2] else "http", cb[0], cb[1])


def get_central():
    with _central_cb_lock:
        return _central_cb


def do_checkin(ips):
    cb = get_central()
    if not cb:
        return False
    try:
        conf = load_conf()
    except Exception:
        return False
    tok = conf.get("token", "")
    claim = {"port": conf.get("port"), "ctr": int(time.time() * 1000), "ips": ips}
    claim["sig"] = base64.b64encode(hmac.new(
        tok.encode(), json.dumps(claim, sort_keys=True, separators=(",", ":")).encode(),
        hashlib.sha256).digest()).decode()
    body = json.dumps(claim).encode()
    url = central_origin() + "/api/checkin"
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return bool(json.loads(r.read().decode()).get("ok"))
    except Exception:
        return False


def checkin_loop():
    global _last_reported_ips
    while True:
        time.sleep(CHECKIN_GAP)
        try:
            flat = sorted(local_ips_flat())
            if flat and flat != _last_reported_ips:
                if do_checkin(flat):
                    _last_reported_ips = flat
        except Exception as e:
            logline(f"checkin: {e}")


def op_ping(d):
    cfgs = public_configs()
    stats = read_stats()
    try:
        net = _read_net(cfgs)
        for k, v in _read_pf_net(cfgs).items():
            net["pf:" + k] = v
        stats["net"] = net
    except Exception:
        pass
    return {"ok": True, "agent": "tnl-node", "version": AGENT_VERSION,
            "central": central_origin(),
            "hostname": socket.gethostname(), "ips": all_ips(), "addrs": all_addrs(), "sha256": _SELF_SHA, "pin": _tls_pin,
            "tunnels": len([c for c in cfgs if c.get("type") != "portfw"]),
            "portfw": len([c for c in cfgs if c.get("type") == "portfw"]),
            "core_ver": _core_ref(), "core_sha": _installed_core_sha()[:12], "arch": _core_arch(),
            **({"front": _front_up()} if os.path.isfile(FRONT_CFG) else {}),
            **({"relay": {"rules": len(_relay_state["rows"]) if _relay_state["live"] else 0, "reach": _relay_state["reach"]}}
               if os.path.isfile(RELAY_CFG) else {}),
            "stats": stats}


DIRECTION_GROUP = 5525068
_DIRECTION_NAME = r"route[1-9][0-9]{0,8}"
_direction_report = ({}, {})


def _direction_validate(routes):
    if not isinstance(routes, dict):
        raise ValueError("invalid directional routes")
    nets, names = set(), set()
    for rid, plan in routes.items():
        if (not re.fullmatch("[0-9a-f]{12}", rid) or not isinstance(plan, dict)
                or plan.get("role") not in ("entry", "exit", "relay")):
            raise ValueError("invalid directional endpoint")
        name = plan.get("name")
        if not isinstance(name, str) or not re.fullmatch(_DIRECTION_NAME, name) or name in names:
            raise ValueError("invalid directional name")
        names.add(name)
        net = ipaddress.IPv4Network(str(plan.get("subnet", "")))
        private = any(net.subnet_of(ipaddress.IPv4Network(s)) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
        if (net.prefixlen != 30 or not private or net in nets
                or type(plan.get("mtu")) is not int or not 576 <= plan["mtu"] <= 9000):
            raise ValueError("invalid directional network or MTU")
        nets.add(net)
        lanes = {"entry": (("down",), ("up",)), "exit": (("up",), ("down", "via")), "relay": (("via",), ("down",))}
        for side, allowed in zip(("rx", "tx"), lanes[plan["role"]]):
            port = plan.get(side)
            if (not isinstance(port, dict) or port.get("lane") not in allowed or not isinstance(port.get("dev"), str)
                    or not NAME_RE.fullmatch(port["dev"]) or len(port["dev"]) > 15):
                raise ValueError("invalid directional leg")
            local, remote = (ipaddress.ip_address(str(port.get(k, ""))) for k in ("local", "remote"))
            outer = port.get("outer")
            if (local.version != remote.version or local == remote or not isinstance(outer, list)
                    or len(outer) != 2 or not all(isinstance(v, str) and is_ipv4(v) for v in outer)):
                raise ValueError("invalid directional leg")
    return routes


def _direction_mac(rid, role):
    value = hashlib.sha256(rid.encode()).digest()[:4]
    return "02:" + ":".join("%02x" % x for x in value) + ":" + {"entry": "01", "exit": "02", "relay": "03"}[role]


def _direction_live():
    return {link["ifname"]: link for link in json.loads(must(["ip", "-j", "-d", "addr", "show"])[1])}


def _direction_owned(link):
    return (str(link.get("group")) == str(DIRECTION_GROUP)
            and re.fullmatch(_DIRECTION_NAME + "[udv]?", link["ifname"])
            and link.get("linkinfo", {}).get("info_kind") in ("bridge", "gretap", "ip6gretap"))


def _direction_drop(devices):
    for link in sorted(devices, key=lambda x: -len(x["ifname"])):
        if _direction_owned(link):
            must(["ip", "link", "del", "dev", link["ifname"]])


def _direction_devices(name, live):
    return (live[key] for key in (name, name + "u", name + "d", name + "v") if key in live)


def _direction_geometry(rid, plan, live, prefixes, members):
    bridge = plan["name"]
    legs = []
    for port in (plan["rx"], plan["tx"]):
        if members[port["dev"]] != port["outer"]:
            raise ValueError("member_changed")
        base = live.get(port["dev"], {})
        if "UP" not in base.get("flags", ()) or not any(a["local"] == port["local"] for a in base.get("addr_info", ())):
            raise ValueError("member_missing")
        ipv6 = ":" in port["local"]
        if plan["mtu"] + (62 if ipv6 else 42) > base["mtu"]:
            raise ValueError("member_mtu")
        key = int.from_bytes(hashlib.sha256((rid + port["lane"]).encode()).digest()[:4], "big")
        legs.append((bridge + port["lane"][0], "ip6gretap" if ipv6 else "gretap", key, port))
    for name in (bridge, legs[0][0], legs[1][0]):
        if name in live and not _direction_owned(live[name]):
            raise ValueError("device_busy")
    net = ipaddress.IPv4Network(plan["subnet"])
    if any(dev != bridge and net.overlaps(prefix) for dev, prefix in prefixes):
        raise ValueError("subnet_busy")
    return bridge, legs, net


def _direction_apply(rid, plan, live, prefixes, members, fdb, neighbours):
    bridge, legs, net = _direction_geometry(rid, plan, live, prefixes, members)
    role, mtu = plan["role"], plan["mtu"]
    own_mac = _direction_mac(rid, role)
    target_mac = _direction_mac(rid, "exit" if role == "entry" else "entry")
    local, peer = (str(net[1]), str(net[2])) if role == "entry" else (str(net[2]), str(net[1]))
    current = live.get(bridge, {})
    stamp = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    good = current.get("ifalias") == stamp and current.get("address") == own_mac and current.get("mtu") == mtu
    good = good and "UP" in current.get("flags", ())
    if role != "relay":
        good = good and any(a["local"] == local and a["prefixlen"] == 30 for a in current.get("addr_info", ()))
    for name, kind, key, port in legs:
        link = live.get(name, {})
        info = link.get("linkinfo", {})
        data, slave = info.get("info_data", {}), info.get("info_slave_data", {})
        good = (good and "UP" in link.get("flags", ()) and link.get("master") == bridge and link.get("mtu") == mtu
                and info.get("info_kind") == kind and link.get("link") == port["dev"]
                and data.get("local") == port["local"] and data.get("remote") == port["remote"]
                and data.get("okey") == str(ipaddress.IPv4Address(key)) and data.get("ikey") == data.get("okey")
                and all(slave.get(k) is False for k in ("learning", "flood", "mcast_flood", "bcast_flood")))
    if not good:
        _direction_drop(_direction_devices(bridge, live))
        must(["ip", "link", "add", "name", bridge, "group", str(DIRECTION_GROUP), "address", own_mac,
              "type", "bridge", "stp_state", "0", "mcast_snooping", "0"])
        for name, kind, key, port in legs:
            args = ["ip", "link", "add", "name", name, "group", str(DIRECTION_GROUP), "type", kind,
                    "local", port["local"], "remote", port["remote"], "key", str(key), "dev", port["dev"]]
            if kind == "ip6gretap":
                args.extend(["encaplimit", "none"])
            must(args)
            must(["ip", "link", "set", name, "mtu", str(mtu), "master", bridge])
            must(["ip", "link", "set", name, "type", "bridge_slave", "learning", "off", "flood", "off",
                  "mcast_flood", "off", "bcast_flood", "off"])
            must(["ip", "link", "set", name, "up"])
        must(["ip", "link", "set", bridge, "mtu", str(mtu), "up"])
        if role != "relay":
            must(["ip", "addr", "add", local + "/30", "dev", bridge])
    if not good or (legs[1][0], target_mac) not in fdb:
        must(["bridge", "fdb", "replace", target_mac, "dev", legs[1][0], "master", "static"])
    if role != "relay" and (not good or (bridge, peer, target_mac) not in neighbours):
        must(["ip", "neigh", "replace", peer, "lladdr", target_mac, "nud", "permanent", "dev", bridge])
    if not good:
        must(["ip", "link", "set", bridge, "alias", stamp])


def _direction_reconcile(routes):
    global _direction_report
    errors = {}
    live = _direction_live()
    wanted = {p["name"] for p in routes.values()}
    old = [x for x in live.values() if _direction_owned(x) and x["ifname"].rstrip("udv") not in wanted]
    _direction_drop(old)
    for link in old:
        del live[link["ifname"]]
    prefixes = {(link["ifname"], ipaddress.ip_interface("%s/%s" % (a["local"], a["prefixlen"])).network)
                for link in live.values() for a in link.get("addr_info", ()) if routes and a["family"] == "inet"}
    if routes:
        for route in json.loads(must(["ip", "-j", "-4", "route", "show", "table", "main"])[1]):
            if route.get("dst", "default") != "default":
                prefixes.add((route.get("dev", ""), ipaddress.IPv4Network(route["dst"], strict=False)))
    fdb = {(x["ifname"], x["mac"]) for x in json.loads(must(["bridge", "-j", "fdb", "show"])[1])
           if x.get("state") == "static" and x.get("master") and not x.get("vlan")} if routes else set()
    neighbours = {(x["dev"], x["dst"], x["lladdr"]) for x in json.loads(must(["ip", "-j", "neigh", "show"])[1])
                  if "PERMANENT" in x.get("state", ()) and x.get("lladdr")} if routes else set()
    members = {}
    for dev in {p[side]["dev"] for p in routes.values() for side in ("rx", "tx")}:
        cfg = read_config(dev) or {}
        members[dev] = [cfg.get("local_ip"), cfg.get("remote_ip")]
    for rid, plan in routes.items():
        try:
            _direction_apply(rid, plan, live, prefixes, members, fdb, neighbours)
        except (RuntimeError, ValueError) as e:
            errors[rid] = str(e) if isinstance(e, ValueError) else "kernel"
            _direction_drop(_direction_devices(plan["name"], _direction_live()))
    _direction_report = (routes, errors)
    if not routes:
        os.remove(_direction_file())


def _direction_file():
    return os.path.join(CONFIG_DIR, "directional.state")


def _direction_resume():
    try:
        with open(_direction_file()) as f:
            routes = _direction_validate(json.load(f))
    except FileNotFoundError:
        return
    _direction_reconcile(routes)


def _direction_probe_plan(d, role):
    rid = d.get("id")
    routes, errors = _direction_report
    plan = routes.get(rid) if isinstance(rid, str) else None
    if not plan or plan["role"] != role or plan != d.get("plan") or rid in errors:
        return None
    return plan


def op_directional_check(d):
    plan = _direction_probe_plan(d, "entry")
    if not plan:
        return {"ok": False, "error": "direction_not_ready"}
    subnet = ipaddress.IPv4Network(plan["subnet"])
    hits, sent, rtt = tun_probe(plan["name"], str(subnet[1]) + "/30", None)
    if not _direction_probe_plan(d, "entry"):
        return {"ok": False, "error": "direction_not_ready"}
    if not sent:
        return {"ok": False, "error": "direction_probe_unavailable"}
    return {"ok": True, "received": hits, "sent": sent, "rtt_ms": rtt}


def op_directional(d):
    if "previous" in d and d["previous"] != _direction_report[0]:
        return {"ok": False, "error": "directional snapshot changed"}
    routes = _direction_validate(d["routes"])
    _write_json_durable(_direction_file(), routes)
    _direction_reconcile(routes)
    return {"ok": True, "errors": _direction_report[1]}


def op_list(d):
    cfgs = public_configs()
    with _health_lock:
        hc = dict(_health_cache)
    pools = {}
    sports = {}
    rots = {}
    for c in cfgs:
        nm = c.get("name") or ""
        if not nm:
            continue
        st = _read_status(nm)
        pair = st["pair"]
        dst = pair["low"] if pair["low_kind"] == "dst" else ""
        src = pair["high"] if pair["high_kind"] == "src" else ""
        if dst or src:
            pools[nm] = {"dst": dst, "src": src}
        if st["path"]["sport"]:
            sports[nm] = st["path"]["sport"]
        if st["rot"]["sport"]:
            rots[nm] = st["rot"]
    routes, route_errors = _direction_report
    return {"configs": cfgs, "health": {c["name"]: hc.get(c["name"], {"up": None}) for c in cfgs},
            "pools": pools, "sports": sports, "rots": rots, "ct": _ct_pressure(),
            "directional": routes, "direction_errors": route_errors}


def op_tunnel(d):
    _require(d, ["type", "self_ip", "peer_ip", "subnet", "host", "name"])
    ttype = d["type"]
    if ttype not in ("vxlan", "gre", "sit", "ipip", "l2tpv3", "fou", "ipsec", "core"):
        raise ValueError("bad type")
    self_ip, peer_ip = d["self_ip"], d["peer_ip"]
    if not is_ipv4(self_ip) or not is_ipv4(peer_ip):
        raise ValueError("bad ip")
    if ip2int(self_ip) == ip2int(peer_ip):
        raise ValueError("self and peer IP are identical")
    local_ips = local_ips_flat()
    if self_ip not in local_ips:
        raise ValueError(f"{self_ip} is not a local IP on this node")
    subnet = d["subnet"]
    if not valid_cidr(subnet, want6=(ttype == "sit")):
        raise ValueError("bad subnet")
    tid = int(d.get("id") or 0)
    if not 1 <= tid <= 65535:
        raise ValueError("id out of range (1-65535)")
    host = int(d["host"])
    if host not in (1, 2):
        raise ValueError("host must be 1 (server) or 2 (client)")
    iface = iface_for_ip(self_ip)
    if not iface or not IFACE_RE.match(iface):
        raise ValueError("no local interface for that IP")
    name = d["name"]
    if not NAME_RE.match(name):
        raise ValueError("bad name")
    tunnel_ip = derive_tunnel_ip(subnet, host)
    obj = {"name": name, "type": ttype, "id": tid, "iface": iface,
           "remote_ip": peer_ip, "tunnel_ip": tunnel_ip, "local_ip": self_ip}
    old = read_config(name)
    obj["enabled"] = _as_bool(d.get("enabled", (old or {}).get("enabled", True)))
    if "probe_min_pct" in d:
        obj["probe_min_pct"] = int(d["probe_min_pct"])
    if ttype == "core":
        if d.get("tuning"):
            obj["tuning"] = d["tuning"]
        for _k, _ in BUF_KNOBS:
            if d.get(_k) not in (None, ""):
                _v = int(d[_k])
                obj[_k] = -1 if _v < 0 else min(_v, 64 << 20)
    if ttype in ("l2tpv3", "fou", "core", "vxlan"):
        if d.get("port") not in (None, ""):
            port = int(d["port"])
            if not 1 <= port <= 65535:
                raise ValueError("bad port")
            obj["port"] = port
    if ttype == "ipsec":
        psk = str(d.get("psk") or "").strip()
        if len(psk) < 32:
            raise ValueError("ipsec needs a psk")
        obj["psk"] = psk
    if ttype == "core":
        role = d.get("role")
        if role not in ("server", "client"):
            raise ValueError("core needs role server|client")
        obj["role"] = role
        cipher = str(d.get("cipher") or "auto").strip().lower()
        if cipher not in ("auto", "aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "xchacha20-poly1305", "none"):
            raise ValueError("bad core cipher")
        obj["cipher"] = cipher
        transport = str(d.get("transport") or "udp").strip().lower()
        if transport not in ("udp", "tcp", "raw", "ws"):
            raise ValueError("bad core transport")
        obj["transport"] = transport
        if _as_bool(d.get("http_direct_return")):
            if (transport != "ws" or cipher == "none" or d.get("srv_cert")
                    or (role == "client" and not _as_bool(d.get("ws_tls")))):
                raise ValueError("invalid direct CDN configuration")
            obj["http_direct_return"] = True
            if "cdn_uplink" in d or "cdn_downlink" in d:
                paths = (d.get("cdn_uplink"), d.get("cdn_downlink"))
                if any(path not in ("direct", "stream", "chunked") for path in paths) or _as_bool(d.get("http_direct_upload")) or d.get("cdn_download_mode"):
                    raise ValueError("invalid CDN paths")
                obj["cdn_uplink"], obj["cdn_downlink"] = paths
            if "cdn_download_mode" in d:
                mode = d["cdn_download_mode"]
                if mode not in ("stream", "chunked") or not _as_bool(d.get("http_direct_upload")):
                    raise ValueError("invalid CDN download mode")
                obj["cdn_download_mode"] = mode
            if role == "client" and _as_bool(d.get("http_direct_upload")):
                obj["http_direct_upload"] = True

        def _clean_pool(key):
            out = [str(x).strip() for x in (d.get(key) or []) if str(x).strip()]
            if len(out) > 64:
                raise ValueError(key + " pool too large (>64)")
            for ip in out:
                if not is_ipv4(ip):
                    raise ValueError("bad " + key + " entry (must be an IPv4 address)")
            return out

        if transport == "ws":
            wh = str(d.get("ws_host") or "").strip()
            if wh:
                if not HOST_RE.match(wh):
                    raise ValueError("bad ws_host")
                obj["ws_host"] = wh
            wp = str(d.get("ws_path") or "").strip()
            if wp:
                if len(wp) > 256 or not re.match(r"^/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*$", wp):
                    raise ValueError("bad ws_path")
                obj["ws_path"] = wp
            _cdn = str(d.get("cdn_carrier") or "").strip().lower()
            if _cdn:
                if _cdn not in ("ws", "http", "grpc"):
                    raise ValueError("bad cdn_carrier")
                if _cdn == "grpc" and role == "client" and not _as_bool(d.get("ws_tls")):
                    raise ValueError("cdn_carrier grpc requires ws_tls")
                if _cdn != "ws":
                    obj["cdn_carrier"] = _cdn
            obj.update(_flow_fields(d, obj, role))
            if _as_bool(d.get("ws_tls")):
                obj["ws_tls"] = True
                _has_pool = bool(d.get("ws_edge_ips")) and bool(d.get("ws_edge_snis"))
                direct_only = obj.get("cdn_uplink") == obj.get("cdn_downlink") == "direct"
                if role == "client" and not obj.get("ws_host") and not _has_pool and not direct_only:
                    raise ValueError("ws_tls requires ws_host")
                ech = str(d.get("ws_ech") or "").strip()
                if ech:
                    if not _b64_ok(ech, 4096):
                        raise ValueError("bad ws_ech")
                    obj["ws_ech"] = ech
                ca = str(d.get("ws_ca") or "")
                if ca.strip():
                    if not _cert_ok(ca):
                        raise ValueError("bad ws_ca")
                    obj["ws_ca"] = ca
                if _as_bool(d.get("sni_split")):
                    obj["sni_split"] = True
                    sp = int(d.get("split_pos") or 0)
                    if sp < 0 or sp > 1400:
                        raise ValueError("bad split_pos")
                    if sp:
                        obj["split_pos"] = sp
                    _sm = str(d.get("sni_mode") or "").strip().lower()
                    if _sm in ("disorder", "fake"):
                        obj["sni_mode"] = _sm
                        st = int(d.get("split_ttl") or 0)
                        if st < 0 or st > MAX_HOP_BUDGET:
                            raise ValueError("split_ttl must be between 0 and %d" % MAX_HOP_BUDGET)
                        if st:
                            obj["split_ttl"] = st
                pips = [str(x).strip() for x in (d.get("ws_edge_ips") or []) if str(x).strip()]
                psnis = d.get("ws_edge_snis") or []
                if pips or psnis:
                    if len(pips) > 64 or len(psnis) > 64:
                        raise ValueError("ws edge pool too large")
                    def _edge(ip):
                        h = ip.rpartition(":")[0] if ":" in ip else ip
                        p = ip.rpartition(":")[2] if ":" in ip else "443"
                        if not is_ipv4(h) or not (p.isdigit() and 1 <= int(p) <= 65535):
                            raise ValueError("bad ws_edge_ip (must be IPv4:port)")
                        return "%s:%s" % (h, p)

                    def _group(v, what):
                        v = str(v or "").strip()
                        if v and not re.match(r"^[a-z0-9_-]{1,16}$", v):
                            raise ValueError("bad %s group" % what)
                        return v
                    pips = [_edge(ip) for ip in pips]
                    clean_snis = []
                    for s in psnis:
                        if not isinstance(s, dict):
                            raise ValueError("bad ws_edge_sni")
                        h = str(s.get("host") or "").strip()
                        if not HOST_RE.match(h):
                            raise ValueError("bad ws_edge_sni host")
                        se = str(s.get("ech") or "").strip()
                        if se and not _b64_ok(se, 4096):
                            raise ValueError("bad ws_edge_sni ech")
                        sg = _group(s.get("group"), "ws_edge_sni")
                        clean_snis.append({"host": h, "ech": se, **({"group": sg} if sg else {})})
                    raw_groups = d.get("ws_edge_ip_groups") or {}
                    if not isinstance(raw_groups, dict):
                        raise ValueError("bad ws_edge_ip_groups")
                    ip_groups = {_edge(str(k).strip()): _group(v, "ws_edge_ip") for k, v in raw_groups.items()}
                    if not set(ip_groups) <= set(pips):
                        raise ValueError("ws_edge_ip_groups names an IP that is not in ws_edge_ips")
                    if pips and clean_snis:
                        if ip_groups or any("group" in s for s in clean_snis):
                            have = set()
                            for ip in pips:
                                if not ip_groups.get(ip):
                                    raise ValueError("ws_edge_ip_groups: edge IP %s has no group" % ip)
                                have.add(ip_groups[ip])
                            used = set()
                            for s in clean_snis:
                                if s.get("group") not in have:
                                    raise ValueError("ws edge pool: SNI %s is in no group that has an edge IP" % s["host"])
                                used.add(s["group"])
                            if have - used:
                                raise ValueError("ws_edge_ip_groups: group %s has edge IPs but no SNI"
                                                 % sorted(have - used)[0])
                        obj["ws_edge_ips"] = pips
                        obj["ws_edge_snis"] = clean_snis
                        if ip_groups:
                            obj["ws_edge_ip_groups"] = ip_groups
                        obj["ws_rotate_secs"] = _rotate_secs(d, "ws_rotate_secs", 28800)
            if role == "client" and _as_bool(d.get("ws_port_roll")):
                obj["ws_port_roll"] = True
            edge = str(d.get("edge_ip") or "").strip()
            if edge:
                host, sep, eport = edge.rpartition(":")
                if not sep:
                    host = edge
                if not HOST_RE.match(host) or (
                        sep and not (eport.isdigit() and 1 <= int(eport) <= 65535)):
                    raise ValueError("bad edge_ip")
                obj["edge_ip"] = edge
            if role == "server":
                sc = str(d.get("srv_cert") or "")
                sk = str(d.get("srv_key") or "")
                if sc.strip() or sk.strip():
                    if obj.get("cdn_carrier") == "grpc":
                        raise ValueError("server TLS termination covers the ws and http carriers only (grpc speaks HTTP/2)")
                    if not _pem_pair_ok(sc, sk):
                        raise ValueError("bad srv_cert/srv_key")
                    obj["srv_cert"] = sc
                    obj["srv_key"] = sk
                    ek = str(d.get("srv_ech_key") or "").strip()
                    ec = str(d.get("srv_ech_conf") or "").strip()
                    if ek or ec:
                        if not _srv_ech_ok(ek, ec):
                            raise ValueError("bad srv_ech")
                        obj["srv_ech_key"] = ek
                        obj["srv_ech_conf"] = ec
        if transport == "raw":
            dl = d.get("raw_down_local") or self_ip
            dp = d.get("raw_down_peer") or peer_ip
            if (dl, dp) != (self_ip, peer_ip):
                if dl not in local_ips or not is_ipv4(dl) or not is_ipv4(dp) or dl == dp:
                    raise ValueError("invalid RAW download addresses")
                if any(d.get(k) for k in ("peer_ips", "src_ips", "pool_listen", "peer_src_ips")):
                    raise ValueError("fixed RAW download addresses cannot use rotating endpoints")
                obj.update(raw_down_local=dl, raw_down_peer=dp)
            profile, down = _raw_pair(d)
            if profile not in RAW_HEADER_LEN:
                raise ValueError("bad raw_profile")
            obj["raw_profile"] = profile
            if down not in RAW_HEADER_LEN:
                raise ValueError("bad raw_profile_down")
            if down != profile:
                obj["raw_profile_down"] = down
            for key, sent in (("raw_gre_ptype", profile), ("raw_gre_ptype_down", down)):
                ptype = int(d.get(key) or 0)
                if not 0 <= ptype <= 0xFFFF:
                    raise ValueError("bad " + key)
                if ptype and sent != "gre":
                    raise ValueError(key + " needs the gre profile")
                if ptype:
                    obj[key] = ptype
            ported = profile in PORTED_RAW_PROFILES or down in PORTED_RAW_PROFILES
            if "bare" in (profile, down):
                rproto = int(d.get("raw_proto") or 0)
                if rproto and not (1 <= rproto <= 255):
                    raise ValueError("bad raw_proto")
                owner = next((k for k, v in RAW_PROTO_NUM.items() if v == rproto and k != "bare"), "")
                if owner:
                    raise ValueError('raw_proto %d is the "%s" profile\'s protocol number; use raw_profile "%s"'
                                     % (rproto, owner, owner))
                if rproto:
                    obj["raw_proto"] = rproto
            if ported:
                rport = int(d.get("raw_port") or 0)
                if rport and not (1 <= rport <= 65535):
                    raise ValueError("bad raw_port")
                if rport:
                    obj["raw_port"] = rport
                rsport = int(d.get("raw_sport") or 0)
                if rsport and not (1 <= rsport <= 65535):
                    raise ValueError("bad raw_sport")
                if rsport and _as_bool(d.get("raw_sport_random")):
                    raise ValueError("raw_sport and raw_sport_random are exclusive")
                if _as_bool(d.get("raw_sport_random")):
                    if profile not in PORTED_RAW_PROFILES:
                        raise ValueError("raw_sport_random re-draws the client's source port, so raw_profile "
                                         "must forge one (%s)" % ", ".join(PORTED_RAW_PROFILES))
                    obj["raw_sport_random"] = True
                elif rsport:
                    obj["raw_sport"] = rsport
            rrot = int(d.get("raw_sport_rotate") or 0)
            if rrot and not ported:
                raise ValueError("raw_sport_rotate cycles a forged source port, so it needs a profile "
                                 "that builds one (%s)" % ", ".join(PORTED_RAW_PROFILES))
            if rrot and not (1 <= rrot <= MAX_SPROT_EVERY):
                raise ValueError("bad raw_sport_rotate")
            if rrot and (int(d.get("raw_sport") or 0) or _as_bool(d.get("raw_sport_random"))):
                raise ValueError("raw_sport_rotate excludes raw_sport and raw_sport_random")
            if rrot:
                obj["raw_sport_rotate"] = rrot
            if _as_bool(d.get("conntrack_bypass")):
                if not ported:
                    raise ValueError("conntrack bypass only means something for a profile that forges "
                                     "ports (%s); others mint one flow, not one per packet"
                                     % ", ".join(PORTED_RAW_PROFILES))
                obj["conntrack_bypass"] = True
            rdp = int(d.get("raw_dports") or 0)
            if rdp and not rrot:
                raise ValueError("raw_dports needs raw_sport_rotate")
            if rdp and profile not in PORTED_RAW_PROFILES:
                raise ValueError("raw_dports spreads the client's destination port, so raw_profile "
                                 "must forge one (%s)" % ", ".join(PORTED_RAW_PROFILES))
            if rdp and not (1 <= rdp <= MAX_DPORTS):
                raise ValueError("bad raw_dports")
            if rdp:
                obj["raw_dports"] = rdp
            if _as_bool(d.get("raw_facade")):
                if profile != down or profile not in RAW_FACADE_PROFILES:
                    raise ValueError("raw_facade dresses udp as DNS and tcp as HTTP in both directions, so "
                                     "raw_profile and raw_profile_down must both be udp or both tcp")
                if obj.get("raw_port") or rdp:
                    raise ValueError("raw_facade sets the forged service port itself, so it cannot "
                                     "combine with raw_port or raw_dports")
                obj["raw_facade"] = True
        blo = int(d.get("sport_lo") or 0)
        bhi = int(d.get("sport_hi") or 0)
        if blo or bhi:
            if not band_ok(blo, bhi):
                raise ValueError("sport_lo/sport_hi must be %d..65535, lo <= hi, at least %d ports wide"
                                 % (MIN_BAND_LO, MIN_BAND_SPAN))
            obj["sport_lo"], obj["sport_hi"] = blo, bhi
        ptries = int(d.get("port_tries") or 0)
        if ptries and not (1 <= ptries <= MAX_PORT_TRIES):
            raise ValueError("bad port_tries")
        if ptries:
            obj["port_tries"] = ptries
        wk = int(d.get("workers") or 0)
        if wk and not (1 <= wk <= MAX_WORKERS):
            raise ValueError("bad workers")
        if wk > 1:
            obj["workers"] = wk
        if transport in ("udp", "raw") and _as_bool(d.get("fec")):
            obj["fec"] = True
            fd = int(d.get("fec_data") or 16)
            fp = int(d.get("fec_parity") or 4)
            if fd < 1 or fp < 1 or fd + fp > 255 or fd > MAX_FEC_DATA:
                raise ValueError("fec_data/fec_parity out of range (>=1, sum<=255, fec_data<=%d)"
                                 % MAX_FEC_DATA)
            obj["fec_data"] = fd
            obj["fec_parity"] = fp
        if transport in ("udp", "tcp", "raw") and role == "client":
            pips = _clean_pool("peer_ips")
            sips = _clean_pool("src_ips")
            if pips or sips:
                if pips:
                    obj["peer_ips"] = pips
                if sips:
                    obj["src_ips"] = sips
                obj["peer_rotate_secs"] = _rotate_secs(d, "peer_rotate_secs", 86400)
        if transport in ("udp", "tcp", "raw") and role == "server" and _as_bool(d.get("pool_listen")):
            obj["pool_listen"] = True
            if transport in ("udp", "tcp"):
                lips = _clean_pool("listen_ips")
                if lips:
                    obj["listen_ips"] = lips
        if transport == "raw" and role == "server":
            psrc = _clean_pool("peer_src_ips")
            if psrc:
                obj["peer_src_ips"] = psrc
        psk = str(d.get("psk") or "").strip()
        if psk:
            if len(psk) < 16:
                raise ValueError("core psk too short (>=16)")
            obj["psk"] = psk
        obfs = _as_bool(d.get("obfs"))
        if obfs and (not psk or cipher == "none"):
            raise ValueError("obfs requires a psk and encryption")
        obj["obfs"] = obfs
        if transport == "raw" and (not psk or cipher == "none"):
            raise ValueError("raw requires a psk")
        if _as_bool(d.get("cover")) and transport == "tcp":
            if not psk or cipher == "none":
                raise ValueError("cover requires a psk and encryption")
            obj["cover"] = True
            sni = str(d.get("cover_sni") or "").strip()
            if not sni:
                raise ValueError("cover requires cover_sni")
            if not HOST_RE.match(sni):
                raise ValueError("bad cover_sni")
            obj["cover_sni"] = sni
        if _as_bool(d.get("gso")):
            obj["gso"] = True
        if _as_bool(d.get("fake_desync")):
            if transport not in ("raw", "tcp", "ws"):
                raise ValueError("fake_desync is supported on the raw, tcp and ws carriers (not udp)")
            if obj.get("cdn_carrier") in ("http", "grpc"):
                raise ValueError("fake_desync does not work on the http/grpc carrier")
            obj["fake_desync"] = True
            ttl = int(d.get("fake_ttl") or 4)
            if ttl < 1 or ttl > MAX_HOP_BUDGET:
                raise ValueError("fake_ttl out of range (1..%d)" % MAX_HOP_BUDGET)
            obj["fake_ttl"] = ttl
            cnt = int(d.get("fake_count") or 2)
            if cnt < 1 or cnt > 64:
                raise ValueError("fake_count out of range (1..64)")
            obj["fake_count"] = cnt
            mode = str(d.get("fake_mode") or "ttl").strip().lower()
            if mode not in ("ttl", "badsum", "both"):
                raise ValueError("bad fake_mode")
            if mode == "both" and cnt == 1:
                raise ValueError("fake_mode both needs fake_count >= 2")
            if (transport == "raw" and role == "client" and mode in ("badsum", "both")
                    and obj["raw_profile"] not in RAW_SUM_PROFILES):
                raise ValueError("fake_mode %s needs a raw profile with a checksum (%s); %s has none"
                                 % (mode, ", ".join(RAW_SUM_PROFILES), obj["raw_profile"]))
            obj["fake_mode"] = mode
    if old and old.get("type") != "portfw":
        teardown_config(old)
    write_config(name, obj)

    def _fail(msg):
        teardown_config(obj)
        if old and old.get("type") != "portfw" and NAME_RE.match(old.get("name", "")):
            write_config(name, old)
            restored = True
            try:
                apply_config(old)
            except Exception:
                restored = False
            old_async_tun = old.get("type") == "core"
            if restored and (not old.get("enabled", True) or old_async_tun or _netdev_exists(name)):
                return {"ok": False, "error": msg}
        try:
            os.remove(os.path.join(CONFIG_DIR, name + ".json"))
        except OSError:
            pass
        return {"ok": False, "error": msg}

    try:
        apply_config(obj)
    except CoreMissing as e:
        return dict(_fail(str(e)), code="no_core")
    except Exception as e:
        return _fail(str(e))
    if not obj.get("enabled", True):
        return {"ok": True, "name": name}
    why = _netdev_missing_reason(name, ttype)
    if why:
        return _fail(why)
    return {"ok": True, "name": name}


def _pf_listen(d, iface):
    listen_ip = str(d.get("listen_ip") or "").strip()
    if listen_ip:
        if not is_ipv4(listen_ip):
            raise ValueError("bad listen IP")
        if listen_ip not in local_ips_flat():
            raise ValueError(f"{listen_ip} is not a local IP on this node")
    if not d.get("iface"):
        liface = iface_for_ip(listen_ip)
        if liface and IFACE_RE.match(liface):
            iface = liface
    return listen_ip, iface


def op_portfw(d):
    _require(d, ["listen_port", "dst_port", "dst_ips"])
    iface = d.get("iface") or default_iface()
    if not iface or not IFACE_RE.match(iface):
        raise ValueError("no interface")
    lp, dp = str(d["listen_port"]), str(d["dst_port"])
    if not (lp.isdigit() and 1 <= int(lp) <= 65535 and dp.isdigit() and 1 <= int(dp) <= 65535):
        raise ValueError("bad port")
    ips = d["dst_ips"] if isinstance(d["dst_ips"], list) else str(d["dst_ips"]).split(",")
    ips = [x.strip() for x in ips if x.strip()]
    if not ips or not all(is_ipv4(x) for x in ips):
        raise ValueError("bad destination IP")
    listen_ip, iface = _pf_listen(d, iface)
    interval = int(d.get("interval_min", 5)) * 60 if d.get("rotate") and len(ips) > 1 else 0
    why = _pf_conflict(iface, lp, listen_ip)
    if why:
        raise ValueError(why)
    tid = max(used_ids(), default=41) + 1
    name = f"portfw{tid}"
    if os.path.exists(os.path.join(CONFIG_DIR, name + ".json")):
        raise ValueError("no free name")
    obj = {"name": name, "type": "portfw", "id": tid, "iface": iface, "listen_port": lp,
           "listen_ip": listen_ip, "dst_ips": ips, "dst_port": dp, "switch_interval": interval,
           "current_index": 0, "last_switch": int(time.time())}
    if not _as_bool(d.get("enabled", True)):
        obj["enabled"] = False
        write_config(name, obj)
        return {"ok": True, "name": name}
    try:
        _pf_swap(obj)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "name": name}


def op_portfw_edit(d):
    _require(d, ["name"])
    old = read_config(d["name"])
    if not old or old.get("type") != "portfw":
        raise ValueError("not found")
    iface = d.get("iface") or old.get("iface") or default_iface()
    if not iface or not IFACE_RE.match(iface):
        raise ValueError("no interface")
    lp = str(d["listen_port"]) if d.get("listen_port") not in (None, "") else str(old.get("listen_port"))
    dp = str(d["dst_port"]) if d.get("dst_port") not in (None, "") else str(old.get("dst_port"))
    if not (lp.isdigit() and 1 <= int(lp) <= 65535 and dp.isdigit() and 1 <= int(dp) <= 65535):
        raise ValueError("bad port")
    if d.get("dst_ips") not in (None, ""):
        ips = d["dst_ips"] if isinstance(d["dst_ips"], list) else str(d["dst_ips"]).split(",")
        ips = [x.strip() for x in ips if x.strip()]
    else:
        ips = list(old.get("dst_ips", []))
    if not ips or not all(is_ipv4(x) for x in ips):
        raise ValueError("bad destination IP")
    rot = d.get("rotate")
    interval = (int(d["interval_min"]) * 60 if d.get("interval_min") not in (None, "")
                else int(old.get("switch_interval", 0) or 0))
    if rot is not None:
        interval = (interval or 300) if rot else 0
    if len(ips) < 2:
        interval = 0
    if "listen_ip" in d:
        listen_ip, iface = _pf_listen(d, iface)
    else:
        listen_ip = str(old.get("listen_ip") or "")
    why = _pf_conflict(iface, lp, listen_ip, skip=old["name"])
    if why:
        raise ValueError(why)
    idx = int(old.get("current_index", 0) or 0)
    if idx >= len(ips):
        idx = 0
    obj = {"name": old["name"], "type": "portfw", "id": old.get("id"), "iface": iface,
           "listen_port": lp, "listen_ip": listen_ip, "dst_ips": ips, "dst_port": dp,
           "switch_interval": interval, "current_index": idx, "last_switch": int(time.time())}
    if not old.get("enabled", True):
        obj["enabled"] = False
        write_config(obj["name"], obj)
        _health_now(obj)
        return {"ok": True, "name": old["name"]}
    try:
        _pf_swap(obj, old)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    _health_now(obj)
    return {"ok": True, "name": old["name"]}


def op_portfw_next(d):
    _require(d, ["name"])
    cfg = read_config(d["name"])
    if not cfg or cfg.get("type") != "portfw":
        raise ValueError("not found")
    if not cfg.get("enabled", True):
        raise ValueError("port forward is off")
    ips = [ip for ip in cfg.get("dst_ips", []) if is_ipv4(ip)]
    if len(ips) < 2:
        raise ValueError("need >=2 destinations to rotate")
    nxt = {**cfg, "current_index": (int(cfg.get("current_index", 0) or 0) + 1) % len(ips),
           "last_switch": int(time.time())}
    _pf_swap(nxt, cfg)
    _health_now(nxt)
    return {"ok": True, "active": ips[nxt["current_index"]]}


def op_delete(d):
    _require(d, ["name"])
    cfg = read_config(d["name"])
    if not cfg:
        return {"ok": True}
    teardown_config(cfg)
    try:
        os.remove(os.path.join(CONFIG_DIR, d["name"] + ".json"))
    except FileNotFoundError:
        pass
    return {"ok": True}


def op_link_enable(d):
    name = _req_name(d)
    enabled = _as_bool(d.get("enabled", True))
    cfg = read_config(name)
    if not cfg:
        raise ValueError("tunnel not found")
    cfg["enabled"] = enabled
    try:
        _set_link_state(cfg, enabled)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    write_config(name, cfg)
    if cfg.get("type") == "portfw":
        _health_now(cfg)
    return {"ok": True}


FRONT_UNIT_PROPS = (
    "Restart=always", "RestartSec=3", "NoNewPrivileges=yes",
    "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
    "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
    "ProtectKernelTunables=yes", "ProtectControlGroups=yes",
    "RestrictAddressFamilies=AF_INET AF_INET6",
    "LockPersonality=yes", "MemoryDenyWriteExecute=yes", "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes", "SystemCallArchitectures=native",
    "TemporaryFileSystem=%s:ro" % CONFIG_DIR, "BindReadOnlyPaths=" + CORE_BIN,
    "BindReadOnlyPaths=" + FRONT_DIR, "InaccessiblePaths=-/dev/shm -/dev/mqueue",
)
FRONT_SETTLE = 1.5
FRONT_RELOAD_WAIT = 3.0


def _front_stop():
    run(["systemctl", "stop", FRONT_UNIT])
    run(["systemctl", "reset-failed", FRONT_UNIT])


def _front_up():
    return _unit_show(FRONT_UNIT, "SubState").get("SubState") == "running"


def _front_read():
    try:
        with open(FRONT_CFG) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _front_settled():
    time.sleep(FRONT_SETTLE)
    if _unit_alive(FRONT_UNIT):
        return ""
    why = _unit_last_error(FRONT_UNIT) or "front did not stay up"
    _front_stop()
    return why


def _front_start():
    try:
        _front_launch()
    except Exception as e:
        return str(e)
    return _front_settled()


def _front_reload():
    inv = _unit_show(FRONT_UNIT, "InvocationID").get("InvocationID", "")
    q = ["journalctl", "-u", FRONT_UNIT, "--no-pager", "-o", "cat", "--show-cursor", "_SYSTEMD_INVOCATION_ID=" + inv]
    cursor = run(q + ["-n", "1"], timeout=10)[1].rpartition("-- cursor: ")[2].strip()
    rc, _, err = run(["systemctl", "kill", "--kill-who=main", "-s", "HUP", FRONT_UNIT], timeout=10)
    if rc != 0:
        return "front reload: " + (err.strip() or "the front is not running")[:200]
    end = time.monotonic() + FRONT_RELOAD_WAIT
    while time.monotonic() < end:
        for ln in run(q + ["--after-cursor=" + cursor], timeout=10)[1].splitlines():
            if ln.startswith("-- cursor: "):
                cursor = ln[len("-- cursor: "):].strip()
            elif "tnl-core: front: routes reloaded" in ln:
                return ""
            elif "tnl-core: front: reload rejected" in ln:
                return ln[ln.find("front: "):][:300]
        time.sleep(0.1)
    return None


def _front_launch():
    _front_stop()
    must(["systemd-run", "--unit", FRONT_UNIT, "--collect"]
         + [a for p in FRONT_UNIT_PROPS for a in ("-p", p)]
         + [CORE_BIN, "--config", FRONT_CFG])


def _front_resume():
    if os.path.isfile(FRONT_CFG) and not _unit_running(FRONT_UNIT):
        _front_launch()


def _front_build(d):
    port = str(d.get("port") or "").strip()
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("front: port must be 1..65535")
    ek = str(d.get("srv_ech_key") or "").strip()
    ec = str(d.get("srv_ech_conf") or "").strip()
    if not ek or not ec:
        raise ValueError("front: srv_ech_key and srv_ech_conf are required (without ECH every inner name "
                         "travels in the clear)")
    if not _srv_ech_ok(ek, ec):
        raise ValueError("front: bad srv_ech")
    routes_in = d.get("routes")
    if not isinstance(routes_in, list) or not routes_in:
        raise ValueError("front: at least one route is required")
    seen = set()
    routes = []
    for r in routes_in:
        if not isinstance(r, dict):
            raise ValueError("front: each route must be an object")
        inner = str(r.get("inner") or "").strip()
        if len(inner) > 253 or not re.match(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$", inner):
            raise ValueError("front: bad inner name")
        if inner in seen:
            raise ValueError("front: duplicate inner name %s" % inner)
        seen.add(inner)
        backend = str(r.get("backend") or "").strip()
        bh, bsep, bp = backend.rpartition(":")
        if not bsep or not is_ipv4(bh) or not bp.isdigit() or not 1 <= int(bp) <= 65535:
            raise ValueError("front: route %s backend must be \"ipv4:port\"" % inner)
        cert = str(r.get("cert") or "")
        key = str(r.get("key") or "")
        if not _pem_pair_ok(cert, key):
            raise ValueError("front: route %s needs a valid cert and key" % inner)
        routes.append({"inner": inner, "backend": backend, "cert": cert, "key": key})
    return {"role": "front", "listen": "0.0.0.0:%d" % int(port), "routes": routes,
            "srv_ech_key": ek, "srv_ech_conf": ec, "tcp_buf": int(d.get("tcp_buf") or 0)}


RELAY_TABLE = "tnl_edge"
RELAY_MARK = 0x746e0000
RELAY_MAX = 4096
RELAY_PORTED = tuple(RAW_PROTO_NUM[p] for p in PORTED_RAW_PROFILES)
RELAY_GAP = 15
RELAY_SEEN = re.compile(r"chain (to|from)_(\d+_\d+_\d+_\d+)_\d+ \{\s+counter packets (\d+)")
RELAY_FORWARD = ["-m", "mark", "--mark", "%#x/0xffff0000" % RELAY_MARK,
                 "-m", "comment", "--comment", RULE_OWNER_PREFIX + "edge-relay", "-j", "ACCEPT"]
_relay_lock = threading.Lock()
_relay_state = {"rows": [], "watch": [], "reach": {}, "live": False}


def _relay_ip(v):
    return isinstance(v, str) and is_ipv4(v)


def _relay_wire(v):
    if (not isinstance(v, list) or len(v) != 2 or not all(type(x) is int for x in v)
            or not 1 <= v[0] <= 255 or not 0 <= v[1] <= 65535 or (v[1] and v[0] not in RELAY_PORTED)):
        raise ValueError("relay: bad wire")
    return v


def _relay_clean(rows):
    if not isinstance(rows, list) or len(rows) > RELAY_MAX:
        raise ValueError("relay: bad table")
    out = []
    for r in rows:
        if not isinstance(r, dict):
            raise ValueError("relay: each row must be an object")
        edge = r.get("edge")
        if (not _relay_ip(r.get("client")) or not _relay_ip(r.get("server")) or not isinstance(edge, list)
                or not edge or not all(_relay_ip(ip) for ip in edge)):
            raise ValueError("relay: bad address")
        out.append({"client": r["client"], "server": r["server"], "edge": edge,
                    "up": _relay_wire(r.get("up")), "down": _relay_wire(r.get("down"))})
    return out


def _relay_watch_clean(rows):
    if not isinstance(rows, list) or len(rows) > RELAY_MAX:
        raise ValueError("relay: bad watch list")
    for r in rows:
        if (not isinstance(r, list) or len(r) != 2 or not _relay_ip(r[0]) or type(r[1]) is not int
                or not 1 <= r[1] <= 65535):
            raise ValueError("relay: bad watch entry")
    return rows


def _relay_script(rows, keep):
    marks = {ip: RELAY_MARK + i for i, ip in enumerate(sorted({ip for r in rows for ip in r["edge"]}), 1)}
    chains, maps = {}, {"by_proto": {}, "by_dst": {}, "by_src": {}}

    def step(way, peer, to, ip, wire, ports):
        server = to if way == "to" else peer
        chain = chains.setdefault((way, peer, to, ip), "%s_%s_%d" % (way, server.replace(".", "_"), len(chains) + 1))
        key = "%s . %s . %d" % (peer, ip, wire[0])
        if wire[1]:
            maps[ports]["%s . %d" % (key, wire[1])] = chain
        else:
            maps["by_proto"][key] = chain

    for r in rows:
        for ip in r["edge"]:
            step("to", r["client"], r["server"], ip, r["up"], "by_dst")
            step("from", r["server"], r["client"], ip, r["down"], "by_src")

    def vmap(name, key):
        items = ", ".join("%s : goto %s" % kv for kv in maps[name].items())
        return "map %s { type %s : verdict; %s}" % (name, key, "elements = { %s } " % items if items else "")

    lead = "ipv4_addr . ipv4_addr . inet_proto"
    out = ["table ip %s" % RELAY_TABLE, "delete table ip %s" % RELAY_TABLE, "table ip %s {" % RELAY_TABLE,
           vmap("by_proto", lead), vmap("by_dst", lead + " . inet_service"), vmap("by_src", lead + " . inet_service")]
    for (_way, _peer, to, ip), name in chains.items():
        out.append("chain %s { counter ip frag-off set ip frag-off & 0xbfff meta mark set %#x notrack ip daddr set %s; }"
                   % (name, marks[ip], to))
    whole = {key.rpartition(" ")[2] for key in maps["by_proto"]}
    out.append("chain defrag { ct state new; }")
    out.append("chain pre { type filter hook prerouting priority -300; policy accept;")
    if "6" in whole:
        out.append("tcp dport { %s } accept" % ", ".join(str(p) for p in sorted(set(keep))))
    if whole:
        out.append("ip saddr . ip daddr . ip protocol vmap @by_proto")
    if maps["by_dst"]:
        out.append("ip saddr . ip daddr . ip protocol . th dport vmap @by_dst")
    if maps["by_src"]:
        out.append("ip saddr . ip daddr . ip protocol . th sport vmap @by_src")
    out += ["}", "chain post { type filter hook postrouting priority 100; policy accept;",
            "ip saddr set meta mark map { %s }" % ", ".join("%#x : %s" % (m, ip) for ip, m in marks.items()),
            "}", "}"]
    return "\n".join(out) + "\n"


def _relay_load():
    rows = _relay_state["rows"]
    _relay_state["live"] = False
    if not rows:
        run(["nft", "delete", "table", "ip", RELAY_TABLE])
        _ipt_del_all("filter", "FORWARD", RELAY_FORWARD)
        return
    with open("/proc/sys/net/ipv4/ip_forward") as f:
        if f.read().strip() != "1":
            enable_ip_forward()
    _ipt_ins_missing("filter", "FORWARD", RELAY_FORWARD)
    must(["nft", "-f", "-"], stdin=_relay_script(rows, [22, int(load_conf().get("port", 8099))]))
    _relay_state["live"] = True


def _relay_set(rows, watch):
    with _relay_lock:
        _relay_state.update(rows=rows, watch=watch)
        if rows or watch:
            os.makedirs(FRONT_DIR, exist_ok=True)
            _write_json_durable(RELAY_CFG, {"rows": rows, "watch": watch})
        else:
            try:
                os.remove(RELAY_CFG)
            except FileNotFoundError:
                pass
        _relay_load()


def _relay_resume():
    try:
        with open(RELAY_CFG) as f:
            st = json.load(f)
    except (OSError, ValueError):
        return
    with _relay_lock:
        _relay_state.update(rows=st.get("rows") or [], watch=st.get("watch") or [])
        _relay_load()


def _relay_listing():
    rc, out, _err = run(["nft", "list", "table", "ip", RELAY_TABLE])
    return out if rc == 0 and _ipt_has("filter", "FORWARD", RELAY_FORWARD) is True else None


def _relay_counts(listing):
    seen = {}
    for way, ip, packets in RELAY_SEEN.findall(listing):
        ends = seen.setdefault(ip.replace("_", "."), {"to": 0, "from": 0})
        ends[way] += int(packets)
    return seen


def _relay_heard(now, before):
    reach = {}
    for ip, ends in now.items():
        was = before.get(ip, {"to": 0, "from": 0})
        if ends["from"] > was["from"]:
            reach[ip] = True
        elif ends["to"] > was["to"]:
            reach[ip] = False
    return reach


def relay_loop():
    seen = {}
    while True:
        time.sleep(RELAY_GAP)
        try:
            with _relay_lock:
                listing = _relay_listing() if _relay_state["rows"] else ""
                if listing is None:
                    _relay_load()
                    logline("edge relay table was missing, loaded it again")
                watch = list(_relay_state["watch"])
            now = _relay_counts(listing or "")
            reach = _relay_heard(now, seen)
            seen = now
            for ip, port in watch:
                reach[ip] = reach.get(ip) or _pf_reachable(ip, str(port)) is True
            _relay_state["reach"] = reach
        except Exception as e:
            logline(f"edge relay: {e}")


def op_front(d):
    rows, watch = _relay_clean(d.get("relays") or []), _relay_watch_clean(d.get("watch") or [])
    try:
        _relay_set(rows, watch)
        why = ""
    except RuntimeError as e:
        why = "relay: " + str(e)[:200]
    out = _front_apply(d)
    return {"ok": False, "error": why} if why and out.get("ok") else out


def _front_apply(d):
    if _as_bool(d.get("stop")):
        _front_stop()
        try:
            os.remove(FRONT_CFG)
        except FileNotFoundError:
            pass
        return {"ok": True}
    obj = _front_build(d)
    _ensure_core()
    prev = _front_read()
    os.makedirs(FRONT_DIR, exist_ok=True)
    _write_json_durable(FRONT_CFG, obj)
    warm = bool(prev) and all(prev.get(k) == obj.get(k) for k in ("listen", "srv_ech_key", "srv_ech_conf", "tcp_buf"))
    if warm and _front_up():
        why = _front_reload()
        if why == "":
            return {"ok": True}
        if why:
            _write_json_durable(FRONT_CFG, prev)
            return {"ok": False, "error": why}
    why = _front_start()
    if why:
        if prev:
            _write_json_durable(FRONT_CFG, prev)
            back = _front_start()
            if back:
                why = "%s; the previous front did not come back either: %s" % (why, back)
        else:
            os.remove(FRONT_CFG)
        return {"ok": False, "error": why}
    return {"ok": True}


def op_core_restart(d):
    name = _req_name(d)
    cfg = read_config(name)
    if not cfg:
        raise ValueError("tunnel not found")
    if cfg.get("type") != "core":
        raise ValueError("only a core tunnel has a process to restart")
    if not _as_bool(cfg.get("enabled", True)):
        return {"ok": False, "error": "tunnel disabled"}
    if not os.path.exists(_cfg_path(name, ".json")):
        return {"ok": False, "error": "core config missing on this node"}
    try:
        up = _core_relaunch(cfg)
    except RuntimeError as e:
        return {"ok": False, "error": str(e)[:300]}
    if not up:
        return {"ok": False, "error": "core did not come up (no iface)"}
    return {"ok": True}


def op_wipe(d):
    if os.path.exists(_direction_file()):
        op_directional({"routes": {}})
    for c in raw_configs():
        try:
            teardown_config(c)
            os.remove(os.path.join(CONFIG_DIR, c["name"] + ".json"))
        except Exception:
            pass
    _front_stop()
    try:
        _relay_set([], [])
    except Exception as e:
        logline(f"wipe: edge relay removal failed: {e}")
    try:
        revert_kernel_tuning()
    except Exception as e:
        logline(f"wipe: kernel tuning revert failed: {e}")
    script = ("sleep 1; systemctl stop " + SERVICE + "; systemctl disable " + SERVICE + "; "
              "rm -f " + SERVICE_FILE + "; systemctl daemon-reload; rm -rf " + CONFIG_DIR)
    rc, _out, err = run(["systemd-run", "--unit", "tnl-node-wipe", "--collect", "sh", "-c", script])
    if rc != 0:
        logline(f"wipe: cleanup unit did not start: {err.strip()[:200]}")
        return {"ok": False}
    _restart_pending.set()
    logline("node wiped by panel request")
    return {"ok": True}


def op_check(d):
    _require(d, ["name"])
    cfg = read_config(d["name"])
    if not cfg or cfg.get("type") == "portfw":
        raise ValueError("not found")
    up = _netdev_exists(cfg["name"])
    crossed = rtt = loss = None
    leak = ""
    if up:
        crossed, rtt, loss = probe_verdict(cfg)
        if crossed is not None:
            leak = route_leak(cfg)
    alive = False if leak else crossed
    return {"ok": True, "health": {"up": up, "alive": alive, "dead": alive is False, "rtt_ms": rtt,
                                   "loss_pct": loss, "crossed": crossed, "leak": leak}}


def _ss_proc(line):
    m = re.search(r'users:\(\("([^"]+)"', line)
    return m.group(1) if m else ""


_CORE_CGROUP = re.compile(r"/" + re.escape(_core_unit("")) + r"(.+)\.service$", re.M)


def _pid_tunnel(pid):
    try:
        with open("/proc/%s/cgroup" % pid) as f:
            m = _CORE_CGROUP.search(f.read())
    except OSError:
        return ""
    return m.group(1) if m else ""


def _ss_tunnels(line):
    return {_pid_tunnel(pid) for pid in re.findall(r"pid=(\d+)", line)}


def _norm_ip(x):
    return str(x or "").strip().strip("[]")


_WILD = ("0.0.0.0", "::", "*", "")


def _decode_hexip(h):
    h = h.strip()
    if set(h) <= {"0"}:
        return "0.0.0.0"
    if len(h) == 8:
        try:
            b = bytes.fromhex(h)
            return "%d.%d.%d.%d" % (b[3], b[2], b[1], b[0])
        except ValueError:
            return None
    return None


def _port_listeners_proc(port, proto):
    files = ("/proc/net/tcp", "/proc/net/tcp6") if proto == "tcp" else ("/proc/net/udp", "/proc/net/udp6")
    found = []
    for path in files:
        try:
            with open(path) as f:
                next(f, None)
                for row in f:
                    parts = row.split()
                    if len(parts) < 4:
                        continue
                    local, st = parts[1], parts[3]
                    if proto == "tcp" and st != "0A":
                        continue
                    hexaddr, _, hexport = local.rpartition(":")
                    try:
                        if int(hexport, 16) != int(port):
                            continue
                    except ValueError:
                        continue
                    found.append((_decode_hexip(hexaddr) or "*", "", set()))
        except (OSError, StopIteration):
            continue
    return found


def _port_listeners(port, proto):
    rc, out, _ = run(["ss", "-H", "-l", "-n", "-p", "-t" if proto == "tcp" else "-u"])
    if rc != 0:
        return _port_listeners_proc(port, proto)
    found = []
    for line in out.splitlines():
        f = line.split()
        if len(f) < 4 or ":" not in f[3]:
            continue
        host, _, lport = f[3].rpartition(":")
        if lport == str(port):
            found.append((_norm_ip(host), _ss_proc(line), _ss_tunnels(line)))
    return found


def _ip_overlap(a, b):
    return not a or not b or a in _WILD or b in _WILD or a == b


def _port_busy(port, proto, ip, own):
    for host, who, tunnels in _port_listeners(port, proto):
        if not _ip_overlap(ip, host) or (own and tunnels == {own}):
            continue
        return True, who, next((t for t in tunnels if t), "")
    return False, "", ""


def _tunnel_ports(c):
    t = c.get("type")
    if t == "core":
        transport = str(c.get("transport") or "udp").lower()
        if c.get("role") != "server" or transport == "raw":
            return []
        port = int(c["port"])
        pool = ([str(x).strip() for x in (c.get("listen_ips") or []) if str(x).strip()]
                if c.get("pool_listen") and transport in ("udp", "tcp") else [])
        return [(ip, port) for ip in pool] or [(str(c.get("local_ip") or ""), port)]
    if t == "vxlan":
        return [("", c["port"])]
    if t == "fou":
        return [("", int(c["port"]))]
    if t == "l2tpv3":
        return [(str(c.get("local_ip") or ""), _l2tp_ids(c)[1])]
    return []


def _pf_conflict(iface, lp, listen_ip, skip=""):
    port = int(lp)
    for c in raw_configs():
        if c.get("name") == skip:
            continue
        if c.get("type") == "portfw":
            if (c.get("iface") == iface and str(c.get("listen_port")) == lp
                    and _ip_overlap(listen_ip, str(c.get("listen_ip") or ""))):
                return f"port {lp} on {iface} is already forwarded by {c['name']}"
            continue
        for ip, p in _tunnel_ports(c):
            if p == port and _ip_overlap(listen_ip, ip):
                return f"port {lp} is used by tunnel {c['name']}"
    for proto in ("tcp", "udp"):
        for host, who, _ in _port_listeners(port, proto):
            if host.startswith("127.") or host == "::1" or not _ip_overlap(listen_ip, host):
                continue
            return f"port {lp}/{proto} is in use on this node" + (f" by {who}" if who else "")
    return ""


SPEED_CHUNK = 1 << 16
SPEED_MAX_SECS = 30
SPEED_MAX_STREAMS = 8
SPEED_ZERO = bytes(SPEED_CHUNK)
_speed_lock = threading.Lock()


def _tun_ip(name):
    rc, out, _ = run(["ip", "-o", "addr", "show", "dev", name, "scope", "global"])
    m = re.search(r"\binet6? ([0-9A-Fa-f:.]+)", out) if rc == 0 else None
    if not m:
        raise ValueError("interface %s has no address" % name)
    return m.group(1)


def _ipt_for(ip):
    return "ip6tables" if ":" in ip else "iptables"


def _speed_rule(name, ip, port):
    return ["-i", name, "-p", "tcp", "-d", ip, "--dport", str(port),
            "-m", "comment", "--comment", RULE_OWNER_PREFIX + name, "-j", "ACCEPT"]


def _speed_conn(c, secs):
    try:
        c.settimeout(secs + 15)
        mode = c.recv(1)
        if mode == b"U":
            got = 0
            while True:
                b = c.recv(SPEED_CHUNK)
                if not b:
                    break
                got += len(b)
            c.sendall(struct.pack(">Q", got))
        elif mode == b"D":
            end = time.time() + secs
            while time.time() < end:
                c.sendall(SPEED_ZERO)
    except (OSError, struct.error):
        pass
    finally:
        try:
            c.close()
        except OSError:
            pass


def _speed_serve(s, rule, secs, ipt):
    end = time.time() + secs * 2 + 30
    s.settimeout(2.0)
    try:
        while time.time() < end:
            try:
                c, _ = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_speed_conn, args=(c, secs), daemon=True).start()
    finally:
        try:
            s.close()
        except OSError:
            pass
        with _apply_lock:
            _ipt_del_all("filter", "INPUT", rule, ipt=ipt)


def _speed_dir(mode, ip, port, src, secs, streams, device=None):
    got = [0] * streams
    span = [None] * streams

    def one(i):
        c = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
        try:
            if device:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
            c.settimeout(10)
            c.bind((src, 0))
            c.connect((ip, port))
            c.settimeout(secs + 15)
            c.sendall(mode)
            t0 = time.time()
            end = t0 + secs
            if mode == b"U":
                while time.time() < end:
                    c.sendall(SPEED_ZERO)
                span[i] = (t0, time.time())
                c.shutdown(socket.SHUT_WR)
                head = b""
                while len(head) < 8:
                    b = c.recv(8 - len(head))
                    if not b:
                        return
                    head += b
                got[i] = struct.unpack(">Q", head)[0]
            else:
                while time.time() < end:
                    b = c.recv(SPEED_CHUNK)
                    if not b:
                        break
                    got[i] += len(b)
                span[i] = (t0, time.time())
        except (OSError, struct.error):
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    th = [threading.Thread(target=one, args=(i,)) for i in range(streams)]
    for x in th:
        x.start()
    for x in th:
        x.join(secs + 30)
    live = [s for s in span if s]
    if not live:
        return 0.0, 0
    el = max(0.001, max(b for _, b in live) - min(a for a, _ in live))
    return round(sum(got) * 8 / 1e6 / el, 1), len(live)


def op_speedtest(d):
    name = _req_name(d)
    secs = min(SPEED_MAX_SECS, max(3, int(d["secs"])))
    mode = str(d.get("mode") or "")
    device = local = None
    if "plan" in d:
        plan = _direction_probe_plan(d, "exit" if mode == "serve" else "entry")
        if not plan or name != plan["name"]:
            return {"ok": False, "error": "direction_not_ready"}
        subnet = ipaddress.IPv4Network(plan["subnet"])
        if mode == "run" and d.get("peer_ip") != str(subnet[2]):
            raise ValueError("invalid directional peer")
        local = str(subnet[2] if mode == "serve" else subnet[1])
        device = name
    if mode == "serve":
        ip = local or _tun_ip(name)
        s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if device:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
        s.bind((ip, 0))
        s.listen(SPEED_MAX_STREAMS * 2)
        port = s.getsockname()[1]
        rule = _speed_rule(name, ip, port)
        with _apply_lock:
            _ipt_ins_missing("filter", "INPUT", rule, _ipt_for(ip))
        threading.Thread(target=_speed_serve, args=(s, rule, secs, _ipt_for(ip)), daemon=True).start()
        return {"ok": True, "ip": ip, "port": port}
    if mode == "run":
        if not _speed_lock.acquire(blocking=False):
            raise ValueError("a speed test is already running on this node")
        try:
            return _speed_run(d, name, secs, local or _tun_ip(name), device)
        finally:
            _speed_lock.release()
    raise ValueError("bad mode")


def _speed_run(d, name, secs, src, device):
    ip = str(d.get("peer_ip") or "")
    port = int(d.get("port") or 0)
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("bad peer")
    if not 1 <= port <= 65535:
        raise ValueError("bad peer")
    streams = min(SPEED_MAX_STREAMS, max(1, int(d["streams"])))
    up, nup = _speed_dir(b"U", ip, port, src, secs, streams, device)
    down, ndown = _speed_dir(b"D", ip, port, src, secs, streams, device)
    if not nup and not ndown:
        raise ValueError("nothing reached %s:%d over %s -- the far end is not listening or the "
                         "tunnel is not carrying" % (ip, port, name))
    return {"ok": True, "up_mbit": up, "down_mbit": down, "up_streams": nup, "down_streams": ndown}


def op_portcheck(d):
    _require(d, ["port"])
    try:
        port = int(d["port"])
    except (TypeError, ValueError):
        raise ValueError("bad port")
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    proto = "tcp" if str(d.get("proto", "udp")).lower() == "tcp" else "udp"
    ip = _norm_ip(d.get("ip")) or None
    if ip and not re.match(r"^[0-9A-Fa-f:.]{1,45}$", ip):
        raise ValueError("bad ip")
    busy, who, tunnel = _port_busy(port, proto, ip, str(d.get("own") or ""))
    if not busy:
        who = next((c["name"] for c in raw_configs() if c.get("type") == "portfw"
                    and str(c.get("listen_port")) == str(port)
                    and _ip_overlap(ip, str(c.get("listen_ip") or ""))), "")
        busy = bool(who)
    return {"ok": True, "busy": busy, "who": who, "tunnel": tunnel}


def op_edge_status(d):
    st = _read_status(_req_name(d))
    return {"ok": True,
            "active": st["active"],
            "pair": st["pair"],
            "health": [h for h in st["health"] if h["kind"] in ("ip", "sni")],
            "ready": st["ready"],
            "events": st["events"],
            "ts": st["ts"],
            "now": int(time.time())}


_PEER_ADDR_RE = re.compile(r"^[0-9A-Fa-f:.]{1,64}$")


def _read_status(name):
    empty = {"active": "", "epoch": 0, "ready": False, "health": [], "events": [], "ts": 0,
             "pair": {"low": "", "high": "", "low_kind": "", "high_kind": ""},
             "rot": {"sport": 0, "dport": 0, "dports": 0, "every": 0, "lo": 0, "hi": 0, "drawn": 0},
             "path": {"sport": 0}}
    try:
        with open(_cfg_path(name, ".status")) as f:
            st = json.load(f)
    except (OSError, ValueError):
        return empty
    if not isinstance(st, dict):
        return empty
    health = []
    for h in (st.get("health") or [])[:256]:
        if not isinstance(h, dict) or not h.get("key"):
            continue
        health.append({"key": str(h.get("key")), "kind": str(h.get("kind") or ""),
                       "state": str(h.get("state") or "healthy"),
                       "fails": int(h.get("fails") or 0),
                       "next_retest_unix": int(h.get("next_retest_unix") or 0),
                       "retest_secs": int(h.get("retest_secs") or 0)})
    events = []
    for e in (st.get("events") or [])[:64]:
        if not isinstance(e, dict):
            continue
        events.append({"seq": int(e.get("seq") or 0), "ts": int(e.get("ts") or 0),
                       "kind": str(e.get("kind") or ""), "code": str(e.get("code") or ""),
                       "detail": str(e.get("detail") or "")})
    pair = st.get("pair") if isinstance(st.get("pair"), dict) else {}
    pk = st.get("path") if isinstance(st.get("path"), dict) else {}
    rt = st.get("rot") if isinstance(st.get("rot"), dict) else {}
    return {"active": str(st.get("active") or ""), "epoch": int(st.get("epoch") or 0),
            "ready": bool(st.get("ready")), "health": health, "events": events,
            "ts": int(st.get("ts") or 0),
            "pair": {"low": str(pair.get("low") or ""), "high": str(pair.get("high") or ""),
                     "low_kind": str(pair.get("low_kind") or ""),
                     "high_kind": str(pair.get("high_kind") or "")},
            "rot": {"sport": _port_or(rt.get("sport"), 0),
                    "dport": _port_or(rt.get("dport"), 0),
                    "dports": max(0, min(MAX_DPORTS, int(rt.get("dports") or 0))),
                    "every": max(0, min(MAX_SPROT_EVERY, int(rt.get("every") or 0))),
                    "lo": _port_or(rt.get("lo"), 0), "hi": _port_or(rt.get("hi"), 0),
                    "drawn": max(0, int(rt.get("drawn") or 0))},
            "path": {"sport": _port_or(pk.get("sport"), 0)}}


def _axis_rows(st, kind):
    ok = lambda v: bool(v) and bool(_PEER_ADDR_RE.match(v))
    return [h for h in st["health"] if h["kind"] == kind and ok(h["key"])]


def _axis_section(st, kind, active):
    rows = _axis_rows(st, kind)
    return {"active": active, "addrs": [h["key"] for h in rows][:64],
            "health": [{k: h[k] for k in ("key", "state", "fails", "next_retest_unix", "retest_secs")} for h in rows],
            "ts": st["ts"]}


def op_peer_status(d):
    st = _read_status(_req_name(d))
    pair = st["pair"]
    return {"ok": True, "now": int(time.time()),
            "dst": _axis_section(st, "dst", pair["low"] if pair["low_kind"] == "dst" else ""),
            "src": _axis_section(st, "src", pair["high"] if pair["high_kind"] == "src" else "")}


CMDBOX_MAX = 64 * 1024


def _write_cmd(name, kind, key, cmd=""):
    if not NAME_RE.match(name):
        raise ValueError("bad name")
    key = str(key or "").strip()
    if not key or len(key) > 255:
        raise ValueError("bad key")
    body = {"kind": kind, "key": key}
    if cmd:
        body["cmd"] = cmd
    path = _cfg_path(name, ".status.select")
    try:
        if os.path.getsize(path) > CMDBOX_MAX:
            return {"ok": False, "error": "command queue full"}
    except OSError:
        pass
    try:
        with open(path, "a") as f:
            f.write(json.dumps(body) + "\n")
    except OSError as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True}


def op_peer_select(d):
    _require(d, ["name", "key"])
    name = str(d["name"])
    if not _is_peer_pool(name):
        return {"ok": False, "error": "no ip pool on this tunnel"}
    return _write_cmd(name, "src" if str(d.get("side")) == "src" else "dst", d.get("key"))


def op_pool_select(d):
    _require(d, ["name", "kind", "key"])
    name = str(d["name"])
    if not _is_ws_pool(name):
        return {"ok": False, "error": "no edge pool on this tunnel"}
    return _write_cmd(name, "sni" if str(d.get("kind")) == "sni" else "ip", d.get("key"))


def op_retest_now(d):
    _require(d, ["name", "kind", "key"])
    name = str(d["name"])
    kind = str(d.get("kind") or "")
    if kind not in ("dst", "src", "ip", "sni"):
        raise ValueError("bad axis")
    if kind in ("ip", "sni") and not _is_ws_pool(name):
        return {"ok": False, "error": "no edge pool on this tunnel"}
    if kind in ("dst", "src") and not _is_peer_pool(name):
        return {"ok": False, "error": "no ip pool on this tunnel"}
    return _write_cmd(name, kind, d.get("key"), cmd="retest")


CORE_VER_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9._-]{1,40}$")
CORE_SHA_RE = re.compile(r"^[0-9a-f]{64}$")

FETCH_MAX_AGENT = 262144
FETCH_MAX_CORE = 64 << 20
FETCH_BUDGET = 150
FETCH_TIMEOUT = 45
FETCH_CHUNK = 256 * 1024
FETCH_TRIES = 6


def _is_central_origin(u):
    with _central_cb_lock:
        cb = _central_cb
    if not cb or cb[2]:
        return False
    try:
        p = urllib.parse.urlsplit(u)
        return p.hostname == cb[0] and int(p.port or 80) == int(cb[1])
    except ValueError:
        return False


def _resumes_at(resp, offset):
    if resp.status != 206:
        return False
    m = re.match(r"\s*bytes\s+(\d+)-", resp.headers.get("Content-Range", "") or "")
    return bool(m) and int(m.group(1)) == offset


def _fetch_url(url, max_bytes):
    u = str(url or "").strip()
    low = u.lower()
    if low.startswith("http://"):
        if not _is_central_origin(u):
            raise ValueError("update url must be https (plaintext is allowed only for the panel's own origin)")
    elif not low.startswith("https://"):
        raise ValueError("update url must be https")
    deadline = time.monotonic() + FETCH_BUDGET
    chunks, got, want, err = [], 0, 0, None
    done = False
    for _ in range(FETCH_TRIES):
        if done or time.monotonic() >= deadline:
            break
        hdrs = {"User-Agent": "tnl-node"}
        if got:
            hdrs["Range"] = "bytes=%d-" % got
        req = urllib.request.Request(u, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as r:
                if got and not _resumes_at(r, got):
                    chunks, got = [], 0
                try:
                    n = int(r.headers.get("Content-Length") or 0)
                except (TypeError, ValueError):
                    n = 0
                want = got + n if n else want
                while got <= max_bytes:
                    if time.monotonic() > deadline:
                        raise ValueError("download gave up after %ds with %d of %d bytes"
                                         % (FETCH_BUDGET, got, want))
                    c = r.read1(FETCH_CHUNK)
                    if not c:
                        done = not want or got >= want
                        break
                    chunks.append(c)
                    got += len(c)
            err = None
        except Exception as e:
            err = e
    if err is not None and not done:
        raise err
    buf = b"".join(chunks)
    if len(buf) > max_bytes:
        raise ValueError("downloaded file is larger than %d bytes" % max_bytes)
    if not buf:
        raise ValueError("downloaded file is empty")
    if want and len(buf) != want:
        raise ValueError("download truncated: got %d of %d bytes" % (len(buf), want))
    return buf


def _verify_update_sig(msg, sig_b64):
    try:
        pub = str(load_conf().get("update_pubkey") or "").strip()
    except Exception:
        return False
    if not pub:
        return False
    if not sig_b64:
        return False
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    kp, sp = os.path.join(CONFIG_DIR, ".upd_pub.pem"), os.path.join(CONFIG_DIR, ".upd_sig.bin")
    try:
        with open(kp, "w") as f:
            f.write(pub)
        with open(sp, "wb") as f:
            f.write(sig)
        p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", kp, "-signature", sp],
                           input=msg, capture_output=True)
        return p.returncode == 0 and b"Verified OK" in (p.stdout or b"")
    except Exception:
        return False
    finally:
        for pth in (kp, sp):
            try:
                os.remove(pth)
            except OSError:
                pass


MANIFEST_TAG = "tnl-manifest-v1"
ROTATE_TAG = "tnl-rotate-v1"
STALE = {"ok": False, "code": "stale_manifest"}


def _statement(text, tag, sig):
    lines = text.split("\n")
    m = dict(ln.split("=", 1) for ln in lines[1:] if "=" in ln)
    if lines[0] != tag or not _verify_update_sig(text.encode(), sig):
        return None
    return m


def _fresh(m, kind, conf=None):
    seen = ((load_conf() if conf is None else conf).get("issued") or {}).get(kind)
    return int(m["issued_ms"]) > (seen if isinstance(seen, int) else 0)


def _note_issued(conf, kind, m):
    conf["issued"] = {**(conf.get("issued") or {}), kind: int(m["issued_ms"])}


def _granted(d, kind):
    m = _statement(str(d.get("manifest") or ""), MANIFEST_TAG, d.get("sig"))
    if m is None:
        return None, {"ok": False, "code": "bad_signature"}
    if (m.get("kind") != kind or m.get("arch") != ("any" if kind == "agent" else _core_arch())
            or not CORE_SHA_RE.match(m.get("sha256", "")) or not CORE_VER_RE.match(m.get("version", ""))
            or not m.get("issued_ms", "").isdigit()):
        return None, {"ok": False, "code": "bad_manifest"}
    return m, None


def _update_pub(pem):
    pem = str(pem or "").strip()
    if "PUBLIC KEY" not in pem or len(pem) > 8192:
        raise ValueError("bad pubkey")
    return pem


def op_set_update_key(d):
    pub = _update_pub(d.get("pubkey"))
    conf = load_conf()
    cur = str(conf.get("update_pubkey") or "").strip()
    if cur == pub:
        return {"ok": True}
    if not cur:
        return {"ok": False, "code": "no_update_key",
                "error": "this node was installed without the panel key; reinstall it with the panel's install command"}
    m = _statement(str(d.get("rotate") or ""), ROTATE_TAG, d.get("sig"))
    if m is None or m.get("pubkey_sha256") != hashlib.sha256(pub.encode()).hexdigest():
        return {"ok": False, "code": "key_mismatch",
                "error": "update key set by another panel; reinstall this node with this panel's install command"}
    conf["update_pubkey"] = pub
    save_conf(conf)
    return {"ok": True}


CORE_STAGED = CORE_BIN + ".new"


def _core_bytes(d, want):
    if d.get("data") is None and d.get("url"):
        try:
            raw = _fetch_url(d["url"], FETCH_MAX_CORE)
        except Exception as e:
            return None, {"ok": False, "code": "download_failed", "error": str(e)[:140]}
    else:
        _require(d, ["data"])
        try:
            raw = base64.b64decode(d["data"], validate=True)
        except Exception:
            raise ValueError("bad base64 payload")
    if len(raw) < 100000:
        return None, {"ok": False, "code": "too_small"}
    if hashlib.sha256(raw).hexdigest() != want:
        return None, {"ok": False, "code": "sha_mismatch"}
    return raw, None


def op_core_put(d):
    m, bad = _granted(d, "core")
    if bad:
        return bad
    want = m["sha256"]
    raw, bad = _core_bytes(d, want)
    if bad:
        return bad
    if os.path.isfile(CORE_BIN) and _installed_core_sha() == want:
        conf = load_conf()
        if conf.get("core_version") != m["version"]:
            conf["core_version"] = m["version"]
            save_conf(conf)
        return {"ok": True, "code": "same"}
    if not _fresh(m, "core"):
        return STALE
    with _core_lock:
        tmp = CORE_STAGED + ".tmp"
        with open(tmp, "wb") as f:
            f.write(raw)
        os.chmod(tmp, 0o755)
        os.replace(tmp, CORE_STAGED)
    return {"ok": True, "code": "staged"}


def op_core_apply(d):
    m, bad = _granted(d, "core")
    if bad:
        return bad
    want = m["sha256"]
    with _core_lock:
        if not os.path.isfile(CORE_STAGED):
            if os.path.isfile(CORE_BIN) and _installed_core_sha() == want:
                return {"ok": True, "code": "same", "restarted": 0}
            return {"ok": False, "code": "nothing_staged"}
        conf = load_conf()
        if not _fresh(m, "core", conf):
            return STALE
        with open(CORE_STAGED, "rb") as f:
            got = hashlib.sha256(f.read()).hexdigest()
        if got != want:
            os.remove(CORE_STAGED)
            return {"ok": False, "code": "sha_mismatch"}
        os.replace(CORE_STAGED, CORE_BIN)
    label = m["version"]
    conf["core_version"] = label
    _note_issued(conf, "core", m)
    save_conf(conf)
    restarted, failed = 0, []
    for c in raw_configs():
        if c.get("type") != "core" or not c.get("enabled", True):
            continue
        try:
            if build_core(c):
                restarted += 1
            else:
                failed.append({"name": c.get("name"),
                               "error": _netdev_missing_reason(c.get("name", ""), "core")
                                      or "core did not come up"})
        except Exception as e:
            failed.append({"name": c.get("name"), "error": str(e)[:120]})
    if os.path.isfile(FRONT_CFG):
        why = _front_start()
        if why:
            failed.append({"name": FRONT_UNIT, "error": why[:120]})
    logline("core %s applied (sha %s); relaunched %d tunnel(s)" % (label, want[:12], restarted))
    return {"ok": True, "code": "applied", "restarted": restarted, "failed": failed}


def op_update(d):
    m, bad = _granted(d, "agent")
    if bad:
        return bad
    src = d.get("code")
    if src is None and d.get("url"):
        try:
            raw = _fetch_url(d["url"], FETCH_MAX_AGENT)
        except Exception as e:
            return {"ok": False, "code": "download_failed", "error": str(e)[:140]}
        try:
            src = raw.decode()
        except UnicodeDecodeError:
            return {"ok": False, "code": "bad_agent", "error": "not utf-8 text"}
    if not isinstance(src, str) or not src.strip():
        raise ValueError("empty code")
    h = hashlib.sha256(src.encode()).hexdigest()
    if m["sha256"] != h:
        return {"ok": False, "code": "sha_mismatch"}
    if h == _SELF_SHA:
        return {"ok": True}
    if not _fresh(m, "agent"):
        return STALE
    try:
        compile(src, "tnl-node.py", "exec")
    except SyntaxError as e:
        return {"ok": False, "code": "bad_agent", "error": str(e)[:140]}
    tmp = INSTALLED + ".new"
    try:
        with open(tmp, "w") as f:
            f.write(src)
        os.chmod(tmp, 0o755)
        py_compile.compile(tmp, doraise=True)
    except Exception as e:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return {"ok": False, "code": "bad_agent", "error": str(e)[:140]}
    try:
        with open(INSTALLED, "rb") as f:
            disk_sha = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        disk_sha = ""
    if disk_sha and disk_sha == _SELF_SHA:
        try:
            shutil.copy2(INSTALLED, INSTALLED + ".bak")
        except OSError:
            pass
    os.replace(tmp, INSTALLED)
    try:
        conf = load_conf()
        _note_issued(conf, "agent", m)
        save_conf(conf)
    except Exception as e:
        logline(f"issued persist: {e}")
    logline(f"agent updated -> sha {h[:12]}, restarting")
    _restart_pending.set()
    subprocess.Popen(["sh", "-c", "sleep 1; systemctl restart tnl-node"],
                     start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return {"ok": True}


def _ech_patch(obj, clean):
    snis = obj.get("ws_edge_snis")
    if snis:
        for s in snis:
            if isinstance(s, dict) and s.get("host") in clean:
                s["ech"] = clean[s["host"]]
    elif obj.get("ws_host") in clean:
        obj["ws_ech"] = clean[obj["ws_host"]]
    return obj


def op_ech_update(d):
    name = _req_name(d)
    _require(d, ["snis"])
    if not (_is_ws_pool(name) or _is_ws_single(name)):
        return {"ok": False, "error": "not a ws tunnel"}
    snis = d.get("snis") or {}
    if not isinstance(snis, dict):
        raise ValueError("bad snis")
    clean = {}
    for h, e in snis.items():
        e = str(e or "").strip()
        if e and _b64_ok(e, 4096):
            clean[str(h)[:255]] = e
    if not clean:
        return {"ok": False, "error": "no valid ech"}
    write_config(name, _ech_patch(read_config(name), clean))
    _write_core_json(name, _ech_patch(_read_core_cfg(name), clean))
    path = _cfg_path(name, ".status.echcmd")
    err = _atomic_write_json(path, {"snis": clean})
    if err:
        return {"ok": False, "error": err}
    return {"ok": True}


def op_kernel_tune(d):
    action = str(d.get("action") or "status").lower()
    if action == "apply":
        err = apply_kernel_tuning()
        if err:
            return {"ok": False, "error": "could not save tuning state; nothing changed"}
        st = tuning_status()
    elif action == "revert":
        revert_kernel_tuning()
        st = tuning_status()
    else:
        st = tuning_status()
    st["ok"] = True
    return st


OPS = {"ping": op_ping, "list": op_list, "check": op_check, "tunnel": op_tunnel,
       "directional": op_directional, "directional-check": op_directional_check,
       "portfw": op_portfw, "portfw-edit": op_portfw_edit, "portfw-next": op_portfw_next,
       "delete": op_delete, "update": op_update, "wipe": op_wipe,
       "portcheck": op_portcheck, "speedtest": op_speedtest, "edge-status": op_edge_status,
       "peer-status": op_peer_status,
       "peer-select": op_peer_select, "pool-select": op_pool_select, "retest-now": op_retest_now,
       "ech-update": op_ech_update,
       "core-put": op_core_put, "core-apply": op_core_apply,
       "set-update-key": op_set_update_key,
       "kernel-tune": op_kernel_tune,
       "link-enable": op_link_enable, "core-restart": op_core_restart,
       "front": op_front}
READ_ONLY = {"ping", "list", "check", "directional-check", "portcheck", "edge-status", "peer-status"}
UNLOCKED = {"speedtest"}

WIRE = {
    "dr": "directional", "dc": "directional-check",
    "pg": "ping", "ls": "list", "ck": "check", "mk": "tunnel", "dl": "delete",
    "up": "update", "wz": "wipe", "pf": "portfw", "pe": "portfw-edit", "pn": "portfw-next",
    "pc": "portcheck", "sd": "speedtest", "es": "edge-status", "ps": "peer-status", "pl": "peer-select",
    "qs": "pool-select", "rt": "retest-now", "eu": "ech-update",
    "cp": "core-put", "ca": "core-apply", "sk": "set-update-key", "kt": "kernel-tune", "le": "link-enable",
    "cr": "core-restart", "fr": "front",
}


def _tls_context():
    global _tls_pin
    if not os.path.isfile(TLS_PEM):
        key = TLS_PEM + ".key"
        _, crt, _ = must(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                          "-nodes", "-days", "3650", "-subj", "/CN=tnl-node", "-keyout", key])
        with open(key) as f:
            pem = crt + f.read()
        os.remove(key)
        _write_durable(TLS_PEM, pem)
    with open(TLS_PEM) as f:
        pem = f.read()
    a = pem.index(ssl.PEM_HEADER)
    der = ssl.PEM_cert_to_DER_cert(pem[a:pem.index(ssl.PEM_FOOTER, a) + len(ssl.PEM_FOOTER)])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(TLS_PEM)
    _tls_pin = hashlib.sha256(der).hexdigest()
    return ctx


def _tls_accept(ctx, sock, until):
    conn = None
    try:
        conn = ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        conn.setblocking(False)
        while True:
            try:
                conn.do_handshake()
                conn.until = until
                return conn
            except ssl.SSLWantReadError:
                rw = ([conn], [])
            except ssl.SSLWantWriteError:
                rw = ([], [conn])
            left = until - time.monotonic()
            if left <= 0 or not any(select.select(*rw, [], left)):
                break
    except OSError:
        pass
    if conn is not None:
        conn.close()
    return None


class NodeServer(ThreadingHTTPServer):
    request_queue_size = 128

    def finish_request(self, request, client_address):
        release = _take_slot(client_address[0])
        if release is None:
            return
        try:
            conn = _tls_accept(self.tls, request, time.monotonic() + Handler.header_budget)
            if conn is not None:
                try:
                    self.RequestHandlerClass(conn, client_address, self)
                finally:
                    self.shutdown_request(conn)
        finally:
            release()


class HeaderDeadline:
    def __init__(self, raw, sock, idle):
        self.raw, self.sock, self.idle, self.until = raw, sock, idle, None

    def arm(self, until):
        self.until = until

    def disarm(self):
        self.until = None
        try:
            self.sock.settimeout(self.idle)
        except OSError:
            pass

    def _tick(self):
        if self.until is None:
            return
        left = self.until - time.monotonic()
        if left <= 0:
            raise TimeoutError("header deadline")
        try:
            self.sock.settimeout(left)
        except OSError:
            pass

    def readline(self, *a):
        self._tick()
        return self.raw.readline(*a)

    def read(self, *a):
        self._tick()
        return self.raw.read(*a)

    def __getattr__(self, name):
        return getattr(self.raw, name)


class Handler(BaseHTTPRequestHandler):
    server_version = "tnl-node"
    timeout = 30
    header_budget = 15

    def log_message(self, *a):
        pass

    def setup(self):
        BaseHTTPRequestHandler.setup(self)
        self.rfile = HeaderDeadline(self.rfile, self.connection, self.timeout)

    def handle_one_request(self):
        self.rfile.arm(self.connection.until)
        try:
            BaseHTTPRequestHandler.handle_one_request(self)
        finally:
            self.rfile.disarm()

    def parse_request(self):
        got = BaseHTTPRequestHandler.parse_request(self)
        self.rfile.disarm()
        return got

    def _authed(self, method):
        want = self.server.conf.get("token", "")
        if not want:
            return False
        sig = self.headers.get("X-Sig", "")
        if not sig:
            return False
        central = "|".join(self.headers.get(h, "") for h in ("X-Central-Host", "X-Central-Port", "X-Central-TLS"))
        return _sig_ok(want, method, self.path, self.headers.get("X-Ctr", ""),
                       self.headers.get("X-Body", ""), central, sig)

    def _resp_sig(self, code, data):
        tok = self.server.conf.get("token", "")
        if not tok:
            return ""
        msg = _resp_sig_msg(self.headers.get("X-Ctr", ""), code, hashlib.sha256(data).hexdigest())
        return base64.b64encode(hmac.new(tok.encode("utf-8"), msg.encode("utf-8"),
                                         hashlib.sha256).digest()).decode()

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        sig = self._resp_sig(code, data)
        if sig:
            self.send_header("X-Resp-Sig", sig)
        self.end_headers()
        self.wfile.write(data)

    def _body(self, cap=1048576):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        n = min(max(n, 0), cap)
        raw = self.rfile.read(n) if n > 0 else b""
        self._raw = raw
        try:
            obj = json.loads(raw.decode()) if raw else {}
        except Exception:
            return {}
        return obj if isinstance(obj, dict) else {}

    def _body_matches_sig(self):
        raw = getattr(self, "_raw", b"")
        try:
            return hmac.compare_digest(self.headers.get("X-Body", "") or "",
                                       hashlib.sha256(raw).hexdigest() if raw else "")
        except Exception:
            return False

    def _handle(self, method):
        path = self.path.split("?", 1)[0]
        if not path.startswith("/api/"):
            self._send(404, {"error": "not found"})
            return
        cmd = WIRE.get(path[5:], "")
        if not self._authed(method):
            self._send(401, {"error": "bad or missing node token"})
            return
        try:
            ctr = int(self.headers.get("X-Ctr", ""))
        except (TypeError, ValueError):
            ctr = -1
        if not _accept_ctr(ctr):
            with _req_ctr_lock:
                cur = _req_ctr
            self._send(409, {"code": "stale_counter", "error": "stale counter", "ctr": cur})
            return
        if cmd not in OPS:
            self._send(404, {"error": "unknown endpoint"})
            return
        if cmd not in READ_ONLY and method != "POST":
            self._send(405, {"error": "use POST"})
            return
        cap = 33554432 if cmd == "core-put" else 1048576
        d = self._body(cap) if method == "POST" else {}
        if not self._body_matches_sig():
            self._send(401, {"error": "body does not match the signature"})
            return
        _trust(self.client_address[0])
        cp = self.headers.get("X-Central-Port")
        if cp:
            ch = str(self.headers.get("X-Central-Host", "")).strip()
            note_central(ch if is_ipv4(ch) else self.client_address[0], cp,
                         str(self.headers.get("X-Central-TLS", "")).strip() not in ("", "0"))
        try:
            if cmd in READ_ONLY:
                res = OPS[cmd](d)
            else:
                if _restart_pending.is_set():
                    self._send(503, {"error": "agent is restarting, retry shortly"})
                    return
                if cmd in UNLOCKED:
                    res = OPS[cmd](d)
                else:
                    with _apply_lock:
                        if _restart_pending.is_set():
                            self._send(503, {"error": "agent is restarting, retry shortly"})
                            return
                        res = OPS[cmd](d)
            self._send(200, res)
        except ValueError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:
            logline(f"op {cmd} error: {e}")
            self._send(500, {"error": "internal error (see node-agent.log)"})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


SERVICE = "tnl-node.service"


def svc(*a):
    run(["systemctl", *a, SERVICE])


def service_active():
    return run(["systemctl", "is-active", "--quiet", SERVICE])[0] == 0


SETTLE_SECS = 6


def service_restart():
    svc("stop")
    svc("reset-failed")
    svc("start")
    end = time.monotonic() + SETTLE_SECS
    while True:
        st = _unit_show(SERVICE, "ActiveState", "SubState", "ExecMainStatus")
        if st.get("ActiveState") == "failed" or st.get("SubState", "").startswith("auto-restart"):
            return "port" if st.get("ExecMainStatus") == str(errno.EADDRINUSE) else "down"
        if time.monotonic() >= end:
            return "" if st.get("ActiveState") == "active" else "down"
        time.sleep(0.25)


def _restart_problem(why, port):
    if why == "port":
        return f"[✘] port {port} is used by another program on this node - pick another port"
    return "[✘] the service did not come up — journalctl -u " + SERVICE


DEP_PACKAGES = ("iproute2", "iptables", "nftables", "openssl", "procps", "kmod", "ca-certificates")
DEP_BINARIES = ("ip", "ss", "iptables", "nft", "openssl", "sysctl", "modprobe", "systemctl", "systemd-run")


def missing_binaries():
    return [b for b in DEP_BINARIES if not shutil.which(b)]


def install_deps():
    if not missing_binaries():
        print("[✔] dependencies already present.")
        return
    print("[*] installing dependencies: " + " ".join(DEP_PACKAGES))
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    try:
        subprocess.run(["apt-get", "update", "-qq"], env=env, timeout=300)
        subprocess.run(["apt-get", "install", "-yqq", *DEP_PACKAGES], env=env, timeout=900)
    except Exception as e:
        print(f"[!] apt failed: {e}")
    still = missing_binaries()
    if still:
        print("[✘] still missing after install: " + " ".join(still))
        print("    install them by hand and run --install again.")
        sys.exit(1)
    print("[✔] dependencies ready.")


def check_tun():
    if not os.path.exists("/dev/net/tun"):
        run(["modprobe", "tun"])
    if not os.path.exists("/dev/net/tun"):
        print("[!] /dev/net/tun is missing — kernel tunnels will work, core tunnels will not start.")
        print("    a container without TUN cannot run the core; ask the host for /dev/net/tun.")


def write_service():
    with open(SERVICE_FILE, "w") as f:
        f.write(f"""[Unit]
Description=tnl node agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env python3 {INSTALLED} --serve
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
""")
    run(["systemctl", "daemon-reload"])


def _prepare_install():
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.chmod(CONFIG_DIR, 0o700)
    if os.path.realpath(SELF_PATH) != INSTALLED:
        shutil.copy2(SELF_PATH, INSTALLED)
        os.chmod(INSTALLED, 0o755)
    return load_conf() if os.path.isfile(NODE_CONF) else {}


def _panel_key(text):
    try:
        return _update_pub(base64.b64decode(str(text).strip(), validate=True).decode())
    except Exception:
        print("[✘] the panel key is not valid - copy it from the panel again")
        return ""


def _cli_key():
    if len(sys.argv) < 4:
        return ""
    key = _panel_key(sys.argv[3])
    if not key:
        sys.exit(1)
    return key


def _finish_install(conf, key):
    if not conf.get("token"):
        conf["token"] = secrets.token_urlsafe(32)
    if key:
        conf["update_pubkey"] = key
    if not conf.get("update_pubkey"):
        print("[!] no panel key: this node refuses agent and core updates until it is reinstalled "
              "with the install command from the panel")
    save_conf(conf)
    install_deps()
    check_tun()
    write_service()
    svc("enable")
    why = service_restart()
    print(_restart_problem(why, conf["port"]) if why else "[✔] node agent installed and started.")
    return why


def _port_or(value, fallback):
    try:
        p = int(str(value).strip())
    except Exception:
        return fallback
    return p if 1 <= p <= 65535 else fallback


def do_install(port="", key=""):
    conf = _prepare_install()
    have = conf.get("port", 8099)
    if port:
        conf["port"] = _port_or(port, have)
    elif sys.stdin.isatty():
        conf["port"] = _port_or(input(f"Agent port [{have}]: "), have)
    else:
        conf["port"] = have
    while not key and not conf.get("update_pubkey") and sys.stdin.isatty():
        typed = input("Panel key (from the panel's manual add dialog, Enter to skip): ").strip()
        if not typed:
            break
        key = _panel_key(typed)
    if _finish_install(conf, key):
        sys.exit(1)
    do_show()


def do_auto_install(port, key=""):
    conf = _prepare_install()
    conf["port"] = _port_or(port, conf.get("port", 8099))
    why = _finish_install(conf, key)
    if why:
        print(f"TNL_INSTALL_FAIL={why}")
        sys.exit(1)
    print("TNL_INSTALL_OK")
    print(f"TNL_NODE_TOKEN={conf['token']}")


def do_show():
    if not os.path.isfile(NODE_CONF):
        print("Not configured yet - run Install first.")
        return
    conf = load_conf()
    print("\n=== register this node in the central panel ===")
    print(f"  host  : {primary_ip() or 'this-node-ip'}")
    print(f"  port  : {conf.get('port', 8099)}")
    print(f"  token : {conf.get('token')}")
    print("================================================\n")


def change_port():
    conf = load_conf() if os.path.isfile(NODE_CONF) else {}
    have = conf.get("port", 8099)
    p = input(f"New agent port [{have}]: ").strip()
    if not p:
        return
    new = _port_or(p, have)
    conf["port"] = new
    save_conf(conf)
    why = service_restart() if os.path.isfile(SERVICE_FILE) else ""
    if why == "port":
        conf["port"] = have
        save_conf(conf)
        why = service_restart()
        print(f"[✘] port {new} is used by another program - the agent stays on {have}")
        if why:
            print(_restart_problem(why, have))
        return
    if why:
        print(_restart_problem(why, new))
        return
    print(f"[✔] port set to {new} - open it to the central server only.")


def regen_token():
    if input("Regenerate token? the old one stops working [y/N]: ").strip().lower() != "y":
        return
    conf = load_conf() if os.path.isfile(NODE_CONF) else {}
    conf["token"] = secrets.token_urlsafe(32)
    save_conf(conf)
    why = service_restart() if os.path.isfile(SERVICE_FILE) else ""
    if why:
        print(_restart_problem(why, conf.get("port", 8099)))
    print("[✔] new token - update it in the central panel:")
    do_show()


def uninstall():
    if input("Uninstall the agent? [y/N]: ").strip().lower() != "y":
        return
    svc("stop")
    svc("disable")
    try:
        os.remove(SERVICE_FILE)
    except FileNotFoundError:
        pass
    run(["systemctl", "daemon-reload"])
    print("[✔] agent service removed (tunnels & configs kept).")
    if input("Also delete node.conf (token/port)? [y/N]: ").strip().lower() == "y":
        try:
            os.remove(NODE_CONF)
        except FileNotFoundError:
            pass
        print("[✔] node.conf removed.")


def do_restart():
    if not os.path.isfile(SERVICE_FILE):
        print("Not installed yet - run Install first.")
        return
    print("[*] restarting the agent (tunnels rebuild on boot, brief blip)...")
    why = service_restart()
    port = (load_conf() if os.path.isfile(NODE_CONF) else {}).get("port", 8099)
    print(_restart_problem(why, port) if why else "[✔] restarted, agent active.")


def status():
    exists = os.path.isfile(SERVICE_FILE)
    conf = load_conf() if os.path.isfile(NODE_CONF) else {}
    cfgs = raw_configs()
    print()
    print(f"  service : {'active' if service_active() else ('installed, stopped' if exists else 'not installed')}")
    print(f"  port    : {conf.get('port', '-')}")
    print(f"  token   : {'set' if conf.get('token') else 'none'}")
    print(f"  tunnels : {len([c for c in cfgs if c.get('type') != 'portfw'])}")
    print(f"  portfw  : {len([c for c in cfgs if c.get('type') == 'portfw'])}")
    print(f"  host IP : {primary_ip() or '?'}")
    print()


def menu():
    if os.geteuid() != 0:
        print("Run as root (sudo).")
        sys.exit(1)
    os.makedirs(CONFIG_DIR, exist_ok=True)
    while True:
        exists = os.path.isfile(SERVICE_FILE)
        st = "active" if service_active() else ("stopped" if exists else "not installed")
        print(f"\n=== tnl-node . agent setup   [{st}] ===")
        print("  1) Install / reinstall (deps + service)")
        print("  2) Show connection info (host/port/token)")
        print("  3) Restart service (apply an updated file)")
        print("  4) Change port")
        print("  5) Regenerate token")
        print("  6) Status")
        print("  7) Uninstall")
        print("  8) Exit")
        c = input("choice: ").strip()
        try:
            if c == "1":
                do_install()
            elif c == "2":
                do_show()
            elif c == "3":
                do_restart()
            elif c == "4":
                change_port()
            elif c == "5":
                regen_token()
            elif c == "6":
                status()
            elif c == "7":
                uninstall()
            elif c == "8":
                break
            else:
                print("invalid.")
        except Exception as e:
            print(f"[!] {e}")


def serve():
    if not os.path.isfile(NODE_CONF):
        print("Not configured. Run the setup menu:  sudo python3 tnl-node.py")
        sys.exit(1)
    if os.geteuid() != 0:
        print("Run as root (sudo).")
        sys.exit(1)
    conf = load_conf()
    port = int(conf.get("port", 8099))
    httpd = NodeServer(("0.0.0.0", port), Handler, bind_and_activate=False)
    try:
        httpd.server_bind()
    except OSError as e:
        print(f"tnl-node did not start - port {port}: {e.strerror}")
        sys.exit(e.errno or 1)
    try:
        os.chmod(CONFIG_DIR, 0o700)
    except Exception:
        pass
    try:
        httpd.tls = _tls_context()
    except Exception as e:
        print(f"tnl-node did not start - tls: {e}")
        sys.exit(1)
    for _ in range(30):
        rc, out, _ = run(["ip", "-4", "route"])
        if any(l.startswith("default") for l in out.splitlines()):
            break
        time.sleep(1)
    try:
        apply_all()
        _direction_resume()
    except Exception as e:
        logline(f"startup apply_all: {e}")
    try:
        _front_resume()
    except Exception as e:
        logline(f"startup front: {e}")
    try:
        _relay_resume()
    except Exception as e:
        logline(f"startup edge relay: {e}")
    threading.Thread(target=relay_loop, daemon=True).start()
    threading.Thread(target=rotation_loop, daemon=True).start()
    threading.Thread(target=health_loop, daemon=True).start()
    _seed_central_cb()
    _seed_trusted()
    _seed_req_ctr()
    threading.Thread(target=checkin_loop, daemon=True).start()
    httpd.server_activate()
    httpd.conf = conf
    print(f"tnl-node agent on https://0.0.0.0:{port}/  (self-contained, token-auth)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "--serve":
        serve()
    elif arg == "--install":
        if os.geteuid() != 0:
            print("Run as root (sudo).")
            sys.exit(1)
        do_install(sys.argv[2] if len(sys.argv) > 2 else "", _cli_key())
    elif arg == "--auto-install":
        if os.geteuid() != 0:
            print("Run as root (sudo).")
            sys.exit(1)
        do_auto_install(sys.argv[2] if len(sys.argv) > 2 else "8099", _cli_key())
    elif arg == "--show":
        do_show()
    else:
        menu()


if __name__ == "__main__":
    main()
