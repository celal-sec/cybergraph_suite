"""Linux network interface detection and host device classification."""

from __future__ import annotations

import re
import subprocess
from typing import Dict, List, Tuple


def get_linux_network_info() -> Dict[str, str]:
    """Read local IP, default gateway, and primary CIDR on Linux without root."""
    info = {"ip": "127.0.0.1", "gateway": "", "cidr": "192.168.1.0/24", "iface": "eth0"}
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True, timeout=2)
        m_gw = re.search(r"default via (\S+) dev (\S+)", out)
        if m_gw:
            info["gateway"] = m_gw.group(1)
            info["iface"] = m_gw.group(2)
        out2 = subprocess.check_output(["ip", "-4", "addr", "show", info["iface"]], text=True, timeout=2)
        m_ip = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out2)
        if m_ip:
            ip = m_ip.group(1)
            prefix = m_ip.group(2)
            info["ip"] = ip
            parts = ip.split(".")
            if len(parts) == 4 and int(prefix) >= 24:
                info["cidr"] = f"{parts[0]}.{parts[1]}.{parts[2]}.0/{prefix}"
            elif len(parts) == 4:
                info["cidr"] = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        pass
    return info


def classify_device_type(
    ip: str,
    hostnames: List[str],
    vendor: str,
    os_name: str,
    open_ports: List[Tuple[str, str]],
    default_gw: str = "",
) -> str:
    """Heuristically classify a host as modem, phone, pc, or generic host."""
    v = (vendor or "").lower()
    o = (os_name or "").lower()
    hn = " ".join(hostnames).lower()
    port_nums = {p for p, _ in open_ports}
    svc_names = {s.lower() for _, s in open_ports}

    router_vendors = (
        "tp-link", "asus", "netgear", "d-link", "zyxel", "mikrotik", "ubiquiti",
        "cisco", "huawei", "zte", "keenetic", "fritz", "avm", "tenda", "mercusys",
        "linksys", "sagemcom", "technicolor", "arris", "sercomm", "arcadyan",
    )
    phone_vendors = (
        "apple", "samsung", "xiaomi", "redmi", "poco", "oneplus", "oppo", "vivo",
        "realme", "motorola", "google", "nokia", "sony mobile", "honor",
    )

    if ip == default_gw or ip.endswith(".1") or ip.endswith(".254"):
        if any(rv in v for rv in router_vendors) or "domain" in svc_names or "upnp" in svc_names or "53" in port_nums or ip == default_gw:
            return "modem"
    if any(rv in v for rv in router_vendors) or "router" in hn or "modem" in hn or "gateway" in hn or "openwrt" in o:
        return "modem"

    if "android" in o or "ios" in o or "iphone" in hn or "ipad" in hn or "galaxy" in hn or "redmi" in hn or "62078" in port_nums or "5555" in port_nums:
        return "phone"
    if any(pv in v for pv in phone_vendors) and not ("windows" in o or "linux" in o or "mac os x" in o or "3389" in port_nums or "22" in port_nums):
        return "phone"

    if any(k in o for k in ("windows", "linux", "ubuntu", "debian", "fedora", "arch", "kali", "macos", "mac os")):
        return "pc"
    if any(p in port_nums for p in ("22", "3389", "445", "135", "5900")):
        return "pc"
    if any(k in v for k in ("intel", "dell", "lenovo", "hewlett", "hp ", "msi", "gigabyte", "asrock", "vmware", "virtualbox", "qemu")):
        return "pc"

    return "host"
