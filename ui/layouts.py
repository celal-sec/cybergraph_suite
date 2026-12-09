"""Multi-layout graph algorithms: Radial, Hierarchical Tree, and Force-Directed."""

from __future__ import annotations

import math
import random
from typing import Dict, List

from core.qt_compat import QPointF


def apply_radial_layout(nodes: Dict[str, any], edges: List[any]) -> None:
    if not nodes:
        return

    networks = [n for n in nodes.values() if n.data.entity_type == "network"]
    device_types = ("modem", "phone", "pc", "host")
    hosts = [n for n in nodes.values() if n.data.entity_type in device_types]
    exits = [n for n in nodes.values() if n.data.entity_type == "exit_node"]

    for idx, net in enumerate(networks):
        net.setPos(idx * 420 - (len(networks) - 1) * 210, -360)

    host_cols = max(1, int(math.ceil(math.sqrt(max(1, len(hosts))))))
    children_map: Dict[str, List[any]] = {nid: [] for nid in nodes}
    for edge in edges:
        if edge.source_node.data.entity_type in device_types:
            children_map[edge.source_node.data.entity_id].append(edge.target_node)

    for idx, host in enumerate(hosts):
        row = idx // host_cols
        col = idx % host_cols
        hx = (col - (host_cols - 1) / 2) * 680
        hy = row * 560
        host.setPos(hx, hy)

        children = children_map.get(host.data.entity_id, [])
        radius = min(340, max(210, 38 * max(1, len(children))))
        for c_idx, child in enumerate(children):
            angle = (2 * math.pi * c_idx) / max(1, len(children)) - math.pi / 2
            cx = hx + radius * math.cos(angle)
            cy = hy + radius * math.sin(angle)
            child.setPos(cx, cy)

            grand_children = [
                e.target_node for e in edges if e.source_node is child and e.target_node is not host
            ]
            for g_idx, gc in enumerate(grand_children):
                g_angle = angle + (g_idx - (len(grand_children) - 1) / 2) * 0.28
                gc.setPos(cx + 220 * math.cos(g_angle), cy + 220 * math.sin(g_angle))

    for idx, ex in enumerate(exits):
        if ex.pos() == QPointF(0, 0):
            ex.setPos(idx * 260, -560)

    for edge in edges:
        edge.update_path()


def apply_hierarchical_layout(nodes: Dict[str, any], edges: List[any]) -> None:
    """Top-down tiers: Network/Exit -> Devices (Modem/PC/Phone) -> Ports/OS -> Vuln/CVE."""
    if not nodes:
        return

    tiers: List[List[any]] = [[], [], [], []]
    for n in nodes.values():
        t = n.data.entity_type
        if t in ("network", "exit_node"):
            tiers[0].append(n)
        elif t in ("modem", "phone", "pc", "host"):
            tiers[1].append(n)
        elif t in ("os", "port", "port_filtered", "port_closed"):
            tiers[2].append(n)
        else:
            tiers[3].append(n)

    y_positions = [-340, -100, 160, 420]
    for tier_idx, group in enumerate(tiers):
        spacing = 245
        start_x = -((len(group) - 1) * spacing) / 2
        for i, node in enumerate(group):
            node.setPos(start_x + i * spacing, y_positions[tier_idx])

    for edge in edges:
        edge.update_path()


def apply_force_layout(nodes: Dict[str, any], edges: List[any], iterations: int = 80) -> None:
    """Organic spring-repulsion (force-directed) Maltego-style layout."""
    if not nodes:
        return

    node_list = list(nodes.values())
    pos: Dict[str, List[float]] = {}
    for i, n in enumerate(node_list):
        p = n.pos()
        if p.x() == 0 and p.y() == 0:
            ang = i * 2.39996
            pos[n.data.entity_id] = [math.cos(ang) * 180 + random.uniform(-20, 20), math.sin(ang) * 180]
        else:
            pos[n.data.entity_id] = [p.x(), p.y()]

    k_repel = 95000.0
    k_spring = 0.035
    ideal_len = 240.0

    for _ in range(iterations):
        disp: Dict[str, List[float]] = {nid: [0.0, 0.0] for nid in pos}

        for i in range(len(node_list)):
            id1 = node_list[i].data.entity_id
            for j in range(i + 1, len(node_list)):
                id2 = node_list[j].data.entity_id
                dx = pos[id1][0] - pos[id2][0]
                dy = pos[id1][1] - pos[id2][1]
                dist = max(40.0, math.hypot(dx, dy))
                force = k_repel / (dist * dist)
                fx, fy = (dx / dist) * force, (dy / dist) * force
                disp[id1][0] += fx
                disp[id1][1] += fy
                disp[id2][0] -= fx
                disp[id2][1] -= fy

        for e in edges:
            s = e.source_node.data.entity_id
            t = e.target_node.data.entity_id
            if s in pos and t in pos:
                dx = pos[t][0] - pos[s][0]
                dy = pos[t][1] - pos[s][1]
                dist = max(1.0, math.hypot(dx, dy))
                force = k_spring * (dist - ideal_len)
                fx, fy = (dx / dist) * force, (dy / dist) * force
                disp[s][0] += fx
                disp[s][1] += fy
                disp[t][0] -= fx
                disp[t][1] -= fy

        for nid, d in disp.items():
            mag = max(1.0, math.hypot(d[0], d[1]))
            step = min(mag, 35.0)
            pos[nid][0] += (d[0] / mag) * step
            pos[nid][1] += (d[1] / mag) * step

    for n in node_list:
        x, y = pos[n.data.entity_id]
        n.setPos(x, y)
    for edge in edges:
        edge.update_path()
