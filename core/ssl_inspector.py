"""Passive TLS/SSL certificate & HTTPS header inspector (handles CA-signed & self-signed certs)."""

from __future__ import annotations

import datetime
import http.client
import os
import socket
import ssl
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

from core.qt_compat import QObject, QThread, Signal


def _flatten_name(name_tuples: Any) -> str:
    if not name_tuples:
        return "-"
    parts: List[str] = []
    for rdn in name_tuples:
        for key, val in rdn:
            parts.append(f"{key}={val}")
    return ", ".join(parts) if parts else "-"


def _decode_pem_with_stdlib_or_openssl(pem_text: str) -> Dict[str, Any]:
    """Best-effort decode of a PEM certificate when CERT_REQUIRED failed (e.g. self-signed modem cert)."""
    decoded: Dict[str, Any] = {}
    # 1) Try Python internal _test_decode_cert if available
    decode_fn = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if callable(decode_fn):
        tmp_path = ""
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8") as tf:
                tf.write(pem_text)
                tmp_path = tf.name
            cert = decode_fn(tmp_path)
            if isinstance(cert, dict) and cert:
                return cert
        except Exception:
            pass
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    # 2) Fallback to `openssl x509` CLI if installed
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-serial"],
            input=pem_text,
            capture_output=True,
            text=True,
            timeout=3,
        )
        if proc.returncode == 0 and proc.stdout:
            for line in proc.stdout.splitlines():
                if line.startswith("subject="):
                    decoded["subject_str"] = line[len("subject="):].strip()
                elif line.startswith("issuer="):
                    decoded["issuer_str"] = line[len("issuer="):].strip()
                elif line.startswith("notBefore="):
                    decoded["notBefore"] = line[len("notBefore="):].strip()
                elif line.startswith("notAfter="):
                    decoded["notAfter"] = line[len("notAfter="):].strip()
                elif line.startswith("serial="):
                    decoded["serialNumber"] = line[len("serial="):].strip()
    except Exception:
        pass
    return decoded


def inspect_ssl_certificate(host: str, port: int = 443, timeout: float = 4.5) -> Dict[str, Any]:
    """Connects to host:port over TLS and extracts certificate & HTTP banner metadata."""
    host = host.strip()
    result: Dict[str, Any] = {
        "ok": False,
        "host": host,
        "port": port,
        "tls_version": "-",
        "cipher": "-",
        "subject": "-",
        "issuer": "-",
        "not_before": "-",
        "not_after": "-",
        "days_left": None,
        "expired": False,
        "self_signed_or_untrusted": False,
        "serial": "-",
        "san": [],
        "http_status": "-",
        "http_server": "-",
        "error": "",
    }

    cert: Dict[str, Any] = {}
    verified_ctx = ssl.create_default_context()
    unverified_ctx = ssl.create_default_context()
    unverified_ctx.check_hostname = False
    unverified_ctx.verify_mode = ssl.CERT_NONE

    try:
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with verified_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    result["tls_version"] = ssock.version() or "-"
                    cinfo = ssock.cipher()
                    if cinfo:
                        result["cipher"] = f"{cinfo[0]} ({cinfo[2]} bit)"
                    cert = ssock.getpeercert() or {}
                    result["ok"] = True
        except ssl.SSLCertVerificationError:
            result["self_signed_or_untrusted"] = True
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    result["tls_version"] = ssock.version() or "-"
                    cinfo = ssock.cipher()
                    if cinfo:
                        result["cipher"] = f"{cinfo[0]} ({cinfo[2]} bit)"
                    der = ssock.getpeercert(binary_form=True)
                    result["ok"] = True
                    if der:
                        pem = ssl.DER_cert_to_PEM_cert(der)
                        cert = _decode_pem_with_stdlib_or_openssl(pem)
    except Exception as exc:
        result["error"] = str(exc)
        return result

    if cert:
        if "subject_str" in cert:
            result["subject"] = cert["subject_str"]
        elif cert.get("subject"):
            result["subject"] = _flatten_name(cert.get("subject"))

        if "issuer_str" in cert:
            result["issuer"] = cert["issuer_str"]
        elif cert.get("issuer"):
            result["issuer"] = _flatten_name(cert.get("issuer"))

        result["serial"] = str(cert.get("serialNumber", "-"))
        san_list = [val for kind, val in cert.get("subjectAltName", []) if kind == "DNS"]
        result["san"] = san_list[:12]

        nb = cert.get("notBefore", "")
        na = cert.get("notAfter", "")
        result["not_before"] = nb or "-"
        result["not_after"] = na or "-"

        if na:
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
                try:
                    exp_dt = datetime.datetime.strptime(na, fmt)
                    delta = (exp_dt - datetime.datetime.utcnow()).days
                    result["days_left"] = delta
                    result["expired"] = delta < 0
                    break
                except Exception:
                    continue

    # Best-effort lightweight HTTPS HEAD banner
    try:
        conn = http.client.HTTPSConnection(host, port=port, timeout=2.5, context=unverified_ctx)
        conn.request("HEAD", "/", headers={"User-Agent": "CYBERGRAPH-SSL-Inspector/1.0"})
        resp = conn.getresponse()
        result["http_status"] = f"{resp.status} {resp.reason}"
        result["http_server"] = resp.getheader("Server") or "-"
        conn.close()
    except Exception:
        pass

    return result


def format_ssl_report(info: Dict[str, Any]) -> str:
    """Formats the inspected SSL certificate dictionary into a readable Turkish report."""
    host = info.get("host", "")
    port = info.get("port", 443)
    if not info.get("ok"):
        return (
            f"=== SSL / TLS SERTİFİKA ÖZETİ ({host}:{port}) ===\n"
            f"[!] Bağlantı / TLS El Sıkışma Hatası: {info.get('error', 'Bilinmeyen hata')}\n"
        )

    days_left = info.get("days_left")
    if days_left is not None:
        if days_left < 0:
            validity_note = f"SÜRESİ DOLMUŞ ({abs(days_left)} gün önce!)"
        elif days_left <= 15:
            validity_note = f"KRİTİK: {days_left} gün kaldı"
        else:
            validity_note = f"Geçerli ({days_left} gün kaldı)"
    else:
        validity_note = "Bilinmiyor"

    trust_note = "Öz-imzalı / Doğrulanmamış" if info.get("self_signed_or_untrusted") else "Güvenilir CA"
    san_str = ", ".join(info.get("san", [])) or "-"
    lines = [
        f"=== SSL / TLS SERTİFİKA ÖZETİ ({host}:{port}) ===",
        f"Güven Durumu  : {trust_note}",
        f"TLS Sürümü    : {info.get('tls_version', '-')}",
        f"Şifreleme     : {info.get('cipher', '-')}",
        f"Konu (Subject): {info.get('subject', '-')}",
        f"Veren (Issuer): {info.get('issuer', '-')}",
        f"Başlangıç     : {info.get('not_before', '-')}",
        f"Bitiş         : {info.get('not_after', '-')}  [{validity_note}]",
        f"Seri No       : {info.get('serial', '-')}",
        f"SAN (Alanlar) : {san_str}",
        f"HTTP Durum    : {info.get('http_status', '-')}",
        f"HTTP Sunucu   : {info.get('http_server', '-')}",
    ]
    return "\n".join(lines) + "\n"


class SslInspectWorker(QThread):
    finished_signal = Signal(dict)

    def __init__(self, host: str, port: int = 443, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.host = host
        self.port = port

    def run(self) -> None:
        res = inspect_ssl_certificate(self.host, self.port)
        self.finished_signal.emit(res)
