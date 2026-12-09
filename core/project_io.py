"""Project save/load (.edexproj) and HTML assessment report export."""

from __future__ import annotations

import datetime
import html
import json
from typing import Any, Dict, List

from .models import ENTITY_STYLES


def save_edexproj(path: str, nodes: Dict[str, Any], edges: List[Any], net_info: Dict[str, str]) -> None:
    """Save full topology state (node positions, properties, edges) to .edexproj JSON."""
    payload = {
        "format": "edexproj",
        "version": "2.0",
        "saved_at": datetime.datetime.now().isoformat(),
        "network_info": net_info,
        "nodes": [
            {
                "id": n.data.entity_id,
                "type": n.data.entity_type,
                "title": n.data.title,
                "subtitle": n.data.subtitle,
                "target": n.data.target_value,
                "x": n.pos().x(),
                "y": n.pos().y(),
                "properties": n.data.properties,
            }
            for n in nodes.values()
        ],
        "edges": [
            {
                "source": e.source_node.data.entity_id,
                "target": e.target_node.data.entity_id,
                "label": e.label,
            }
            for e in edges
        ],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def load_edexproj(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def export_html_report(
    path: str,
    nodes: Dict[str, Any],
    net_info: Dict[str, str],
    graph_png_b64: str = "",
) -> None:
    """Generate a self-contained cyberpunk/clean HTML network assessment report."""
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    devices = [n.data for n in nodes.values() if n.data.entity_type in ("modem", "phone", "pc", "host", "exit_node")]
    ports = [n.data for n in nodes.values() if n.data.entity_type.startswith("port")]
    vulns = [n.data for n in nodes.values() if n.data.entity_type == "vuln"]

    def esc(s: Any) -> str:
        return html.escape(str(s or ""))

    dev_rows = "\n".join(
        f"<tr><td><span class='badge' style='border-color:{ENTITY_STYLES.get(d.entity_type, {}).get('color', '#00f5d4')}'>"
        f"{esc(ENTITY_STYLES.get(d.entity_type, {}).get('label', d.entity_type))}</span></td>"
        f"<td><strong>{esc(d.title)}</strong></td>"
        f"<td>{esc(d.subtitle)}</td>"
        f"<td>{esc(d.properties.get('os', '-'))}</td>"
        f"<td>{esc(d.properties.get('state', '-'))}</td></tr>"
        for d in devices
    )

    port_rows = "\n".join(
        f"<tr><td>{esc(p.properties.get('host', ''))}</td>"
        f"<td><strong>{esc(p.title)}</strong></td>"
        f"<td>{esc(p.subtitle)}</td>"
        f"<td>{esc(p.properties.get('state', ''))}</td></tr>"
        for p in ports
    )

    vuln_rows = "\n".join(
        f"<tr><td>{esc(v.properties.get('host', ''))} {esc(v.properties.get('port', ''))}</td>"
        f"<td><strong style='color:#ff2a85'>{esc(v.title)}</strong></td>"
        f"<td><pre>{esc(v.properties.get('output', v.subtitle))}</pre></td></tr>"
        for v in vulns
    )

    img_block = (
        f"<div class='card'><h2>Ağ Topolojisi</h2><img src='data:image/png;base64,{graph_png_b64}' style='max-width:100%;border:1px solid #00f5d4;border-radius:6px;'/></div>"
        if graph_png_b64
        else ""
    )

    doc = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>CYBERGRAPH Raporu</title>
<style>
  body {{ background:#050810; color:#e2f3ff; font-family: 'Segoe UI', monospace; margin:0; padding:28px; }}
  h1 {{ color:#00f5d4; letter-spacing:2px; border-bottom:2px solid #00f5d4; padding-bottom:10px; }}
  h2 {{ color:#ff2a85; margin-top:0; }}
  .meta {{ color:#8ab4d8; margin-bottom:20px; }}
  .stats {{ display:flex; gap:14px; margin-bottom:20px; }}
  .stat {{ background:#091120; border:1px solid #1b3152; border-radius:6px; padding:12px 18px; flex:1; }}
  .stat b {{ display:block; font-size:22px; color:#00f5d4; }}
  .card {{ background:#080e1a; border:1px solid #1b3152; border-radius:8px; padding:18px; margin-bottom:20px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ border-bottom:1px solid #162844; padding:8px 10px; text-align:left; vertical-align:top; }}
  th {{ color:#00f5d4; background:#060a12; }}
  .badge {{ border:1px solid #00f5d4; padding:2px 6px; border-radius:4px; font-size:11px; }}
  pre {{ margin:0; white-space:pre-wrap; color:#cbeaff; font-size:12px; }}
  @media print {{ body {{ background:#fff; color:#111; }} .card {{ border-color:#ccc; }} th {{ background:#f2f2f2; color:#000; }} }}
</style>
</head>
<body>
  <h1>CYBERGRAPH — Ağ Değerlendirme Raporu</h1>
  <div class="meta">Tarih: {esc(now)} &nbsp;|&nbsp; Arayüz: {esc(net_info.get('iface'))} &nbsp;|&nbsp; Yerel IP: {esc(net_info.get('ip'))} &nbsp;|&nbsp; Gateway: {esc(net_info.get('gateway'))}</div>
  <div class="stats">
    <div class="stat"><span>Cihaz / Hop</span><b>{len(devices)}</b></div>
    <div class="stat"><span>Port / Servis</span><b>{len(ports)}</b></div>
    <div class="stat"><span>NSE / CVE Bulgu</span><b style="color:#ff2a85">{len(vulns)}</b></div>
  </div>
  {img_block}
  <div class="card"><h2>Keşfedilen Cihazlar</h2><table><thead><tr><th>Sınıf</th><th>IP / Başlık</th><th>Hostname / Vendor</th><th>İşletim Sistemi</th><th>Durum</th></tr></thead><tbody>{dev_rows or '<tr><td colspan="5">Kayıt yok</td></tr>'}</tbody></table></div>
  <div class="card"><h2>Portlar &amp; Servisler</h2><table><thead><tr><th>Host</th><th>Port / Servis</th><th>Sürüm</th><th>Durum</th></tr></thead><tbody>{port_rows or '<tr><td colspan="4">Kayıt yok</td></tr>'}</tbody></table></div>
  <div class="card"><h2>NSE &amp; CVE Bulguları</h2><table><thead><tr><th>Hedef</th><th>Bulgu</th><th>Detay</th></tr></thead><tbody>{vuln_rows or '<tr><td colspan="3">Bulgu yok</td></tr>'}</tbody></table></div>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
