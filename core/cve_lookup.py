"""Passive CVE & Advisory metadata lookup for discovered service versions."""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Dict, List, Tuple

from .models import EdgeData, EntityData


def lookup_advisories_for_service(
    host: str,
    port: str,
    proto: str,
    product: str,
    version: str,
    service: str,
) -> Tuple[List[EntityData], List[EdgeData], str]:
    """
    Query local `searchsploit --json` (metadata only) for matching advisories/CVEs.
    Returns (entities, edges, status_message). Never executes or copies exploit code.
    """
    query = " ".join(x for x in (product or service, version) if x).strip()
    if not query or query == "unknown":
        return [], [], "Servis/sürüm bilgisi yetersiz (önce -sV taraması çalıştırın)."

    ss_bin = shutil.which("searchsploit")
    if not ss_bin:
        return (
            [],
            [],
            "Sistemde 'searchsploit' (exploitdb) kurulu değil. Kurulum: sudo apt install exploitdb",
        )

    try:
        proc = subprocess.run(
            [ss_bin, "--json", query],
            capture_output=True,
            text=True,
            timeout=10,
        )
        data = json.loads(proc.stdout or "{}")
    except Exception as exc:
        return [], [], f"Danışma sorgu hatası: {exc}"

    results: List[Dict[str, str]] = data.get("RESULTS_EXPLOIT", [])[:8]
    if not results:
        return [], [], f"'{query}' için kayıtlı advisory/CVE eşleşmesi bulunamadı."

    port_node_id = f"port:{host}:{port}/{proto}"
    entities: List[EntityData] = []
    edges: List[EdgeData] = []

    for item in results:
        edb_id = str(item.get("EDB-ID", item.get("id", "adv")))
        title = str(item.get("Title", "Advisory"))
        date = str(item.get("Date_Published", item.get("Date", "")))
        adv_type = str(item.get("Type", ""))
        platform = str(item.get("Platform", ""))
        codes = str(item.get("Codes", ""))

        vid = f"vuln:{host}:{port}:EDB-{edb_id}"
        entities.append(
            EntityData(
                entity_id=vid,
                entity_type="vuln",
                title=f"EDB-{edb_id}" + (f" ({codes[:16]})" if codes else ""),
                subtitle=title[:38] + ("..." if len(title) > 38 else ""),
                target_value=host,
                properties={
                    "host": host,
                    "port": f"{port}/{proto}",
                    "query": query,
                    "advisory_id": f"EDB-{edb_id}",
                    "cve_codes": codes,
                    "type": adv_type,
                    "platform": platform,
                    "published": date,
                    "output": f"Title: {title}\nCodes: {codes}\nDate: {date}\nType: {adv_type} | Platform: {platform}",
                },
            )
        )
        edges.append(EdgeData(port_node_id, vid, "advisory"))

    return entities, edges, f"'{query}' için {len(entities)} advisory/CVE kaydı eklendi."
