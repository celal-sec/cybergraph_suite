"""Nmap XML output parser into EntityData nodes and EdgeData edges."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from .models import EdgeData, EntityData
from .network_utils import classify_device_type


def parse_nmap_xml(
    xml_path: str,
    source_target: str = "",
    default_gw: str = "",
) -> Tuple[List[EntityData], List[EdgeData]]:
    """Parse Nmap XML output into classified EntityData nodes and EdgeData edges."""
    entities: Dict[str, EntityData] = {}
    edges: List[EdgeData] = []
    seen_edges: set[Tuple[str, str, str]] = set()

    def add_entity(ent: EntityData) -> None:
        if ent.entity_id not in entities:
            entities[ent.entity_id] = ent
        else:
            existing = entities[ent.entity_id]
            existing.properties.update(ent.properties)
            if ent.subtitle:
                existing.subtitle = ent.subtitle
            if existing.entity_type == "host" and ent.entity_type in ("modem", "phone", "pc"):
                existing.entity_type = ent.entity_type

    def add_edge(src: str, dst: str, label: str) -> None:
        key = (src, dst, label)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append(EdgeData(src, dst, label))

    tree = ET.parse(xml_path)
    root = tree.getroot()

    parent_net_id: Optional[str] = None
    if "/" in source_target or "-" in source_target:
        parent_net_id = f"net:{source_target}"
        add_entity(
            EntityData(
                entity_id=parent_net_id,
                entity_type="network",
                title=source_target,
                subtitle="Target Network / Range",
                target_value=source_target,
                properties={"target": source_target},
            )
        )

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.get("state", "unknown") if status_el is not None else "unknown"
        if state == "down":
            continue

        ip_addr = ""
        mac_addr = ""
        vendor = ""
        for addr_el in host_el.findall("address"):
            atype = addr_el.get("addrtype", "")
            if atype in ("ipv4", "ipv6") and not ip_addr:
                ip_addr = addr_el.get("addr", "")
            elif atype == "mac":
                mac_addr = addr_el.get("addr", "")
                vendor = addr_el.get("vendor", "")

        if not ip_addr:
            continue

        hostnames = [
            hn.get("name", "")
            for hn in host_el.findall("./hostnames/hostname")
            if hn.get("name")
        ]
        primary_hostname = hostnames[0] if hostnames else ""

        os_el = host_el.find("os")
        best_os_name = ""
        best_os_acc = "?"
        if os_el is not None:
            best_match = os_el.find("osmatch")
            if best_match is not None:
                best_os_name = best_match.get("name", "")
                best_os_acc = best_match.get("accuracy", "?")

        open_ports_summary: List[Tuple[str, str]] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                pstate_el = port_el.find("state")
                if pstate_el is not None and pstate_el.get("state") == "open":
                    svc_el = port_el.find("service")
                    open_ports_summary.append(
                        (port_el.get("portid", ""), svc_el.get("name", "") if svc_el is not None else "")
                    )

        dev_type = classify_device_type(
            ip_addr, hostnames, vendor, best_os_name, open_ports_summary, default_gw=default_gw
        )

        host_id = f"host:{ip_addr}"
        host_props: Dict[str, Any] = {
            "ip": ip_addr,
            "device_class": dev_type,
            "state": state,
            "hostnames": hostnames,
        }
        if mac_addr:
            host_props["mac"] = mac_addr
        if vendor:
            host_props["vendor"] = vendor
        if best_os_name:
            host_props["os"] = best_os_name

        subtitle_parts = []
        if primary_hostname:
            subtitle_parts.append(primary_hostname)
        if vendor:
            subtitle_parts.append(vendor)
        elif mac_addr:
            subtitle_parts.append(mac_addr)

        add_entity(
            EntityData(
                entity_id=host_id,
                entity_type=dev_type,
                title=ip_addr,
                subtitle=" | ".join(subtitle_parts) if subtitle_parts else f"State: {state}",
                target_value=ip_addr,
                properties=host_props,
            )
        )

        if parent_net_id:
            add_edge(parent_net_id, host_id, "contains")

        if best_os_name:
            os_id = f"os:{ip_addr}:{best_os_name}"
            add_entity(
                EntityData(
                    entity_id=os_id,
                    entity_type="os",
                    title=best_os_name[:32] + ("..." if len(best_os_name) > 32 else ""),
                    subtitle=f"Accuracy: {best_os_acc}%",
                    target_value=ip_addr,
                    properties={"os_name": best_os_name, "accuracy": f"{best_os_acc}%", "host": ip_addr},
                )
            )
            add_edge(host_id, os_id, "runs_os")

        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                proto = port_el.get("protocol", "tcp")
                portid = port_el.get("portid", "")
                pstate_el = port_el.find("state")
                pstate = pstate_el.get("state", "unknown") if pstate_el is not None else "unknown"

                svc_el = port_el.find("service")
                svc_name = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
                product = svc_el.get("product", "") if svc_el is not None else ""
                version = svc_el.get("version", "") if svc_el is not None else ""
                extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""
                cpes = [c.text for c in port_el.findall("./service/cpe") if c.text]

                if pstate == "open":
                    etype = "port"
                elif "filtered" in pstate:
                    etype = "port_filtered"
                else:
                    etype = "port_closed"

                ver_str = " ".join(x for x in (product, version) if x).strip()
                port_id_key = f"port:{ip_addr}:{portid}/{proto}"
                add_entity(
                    EntityData(
                        entity_id=port_id_key,
                        entity_type=etype,
                        title=f"{portid}/{proto} ({svc_name})",
                        subtitle=ver_str if ver_str else f"State: {pstate}",
                        target_value=f"{ip_addr}:{portid}",
                        properties={
                            "host": ip_addr,
                            "port": portid,
                            "protocol": proto,
                            "state": pstate,
                            "service": svc_name,
                            "product": product,
                            "version": version,
                            "extrainfo": extrainfo,
                            "cpe": cpes,
                        },
                    )
                )
                add_edge(host_id, port_id_key, pstate)

                for script_el in port_el.findall("script"):
                    sid = script_el.get("id", "nse-script")
                    sout = (script_el.get("output") or "").strip()
                    vuln_id = f"vuln:{ip_addr}:{portid}:{sid}"
                    first_line = sout.splitlines()[0] if sout else "Output available"
                    add_entity(
                        EntityData(
                            entity_id=vuln_id,
                            entity_type="vuln",
                            title=sid,
                            subtitle=first_line[:36] + ("..." if len(first_line) > 36 else ""),
                            target_value=ip_addr,
                            properties={"host": ip_addr, "port": f"{portid}/{proto}", "script_id": sid, "output": sout},
                        )
                    )
                    add_edge(port_id_key, vuln_id, "finding")

        hostscript_el = host_el.find("hostscript")
        if hostscript_el is not None:
            for script_el in hostscript_el.findall("script"):
                sid = script_el.get("id", "host-script")
                sout = (script_el.get("output") or "").strip()
                vuln_id = f"vuln:{ip_addr}:host:{sid}"
                first_line = sout.splitlines()[0] if sout else "Output available"
                add_entity(
                    EntityData(
                        entity_id=vuln_id,
                        entity_type="vuln",
                        title=sid,
                        subtitle=first_line[:36] + ("..." if len(first_line) > 36 else ""),
                        target_value=ip_addr,
                        properties={"host": ip_addr, "script_id": sid, "output": sout},
                    )
                )
                add_edge(host_id, vuln_id, "finding")

        trace_el = host_el.find("trace")
        if trace_el is not None:
            prev_id = host_id
            hops = trace_el.findall("hop")
            for idx, hop_el in enumerate(hops):
                hip = hop_el.get("ipaddr", "")
                httl = hop_el.get("ttl", "?")
                hrtt = hop_el.get("rtt", "?")
                hhost = hop_el.get("host", "")
                if not hip or hip == ip_addr:
                    continue
                hop_id = f"host:{hip}" if idx == 0 else f"exit:{hip}"
                hop_type = "modem" if idx == 0 else "exit_node"
                add_entity(
                    EntityData(
                        entity_id=hop_id,
                        entity_type=hop_type,
                        title=hip,
                        subtitle=f"TTL {httl} | {hrtt}ms" + (f" ({hhost})" if hhost else ""),
                        target_value=hip,
                        properties={"ip": hip, "ttl": httl, "rtt_ms": hrtt, "hostname": hhost, "role": "exit_hop"},
                    )
                )
                add_edge(prev_id, hop_id, f"hop {httl}")
                prev_id = hop_id

    return list(entities.values()), edges
