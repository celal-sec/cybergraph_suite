# CYBERGRAPH — Modüler Linux Ağ Keşif & Topoloji Arayüzü

**CYBERGRAPH**, Linux ortamları için `PyQt6` (veya `PySide6`) ile geliştirilmiş, **eDEX-UI** ve **Maltego** esintili görsel ağ keşif, topoloji haritalama, canlı paket izleme ve pasif SSL/CVE inceleme aracıdır.

![CYBERGRAPH Logo](assets/cybergraph_logo.jpg)

## Kurulum (Linux)

Sistem paketleri:
```bash
sudo apt update
sudo apt install nmap python3-pyqt6 tshark exploitdb
```
> Not: `tshark` (veya `tcpdump`) **Canlı Trafik** sekmesi için, `exploitdb` (`searchsploit`) ise sağ tık **CVE / Advisory** araması için isteğe bağlıdır.

`pip` ile kurulum:
```bash
pip install -r requirements.txt
```

## Çalıştırma

```bash
cd cybergraph
python3 main.py
```

## Öne Çıkan Özellikler

- **eDEX-UI Açılış & Canlı Telemetri HUD:** CRT tarama efektli açılış ekranı ve alt durum çubuğunda anlık **CPU%**, **RAM%** ve **RX/TX** ağ grafiği.
- **İnteraktif Topoloji Haritası:** Radyal, Hiyerarşik ve Fizik Tabanlı (`Force-Directed`) yerleşim; katman filtreleri; bilgisayar ve modemlerde **Daha Az / Daha Fazla Göster** alt düğüm daraltma.
- **Keşif Merkezi:** **Tüm Ağ**, **Modemler & Ağ Geçitleri** ve **Cihazlar & Servisler** bölümleriyle tek tıkla ağ keşfi, yönetim portu denetimi ve hızlı **SSL/TLS Sertifika Özeti**.
- **Canlı Trafik İzleyici:** `tshark` / `tcpdump` üzerinden gerçek zamanlı paket akışı, BPF filtresi, protokol sayaçları ve aktif IP'leri doğrudan topolojiye aktarma.
- **Gerçek Linux PTY Terminali (`TIOCSCTTY`):** `sudo` parola istemlerini doğrudan uygulama içi terminalde gizli parola moduyla yönetir.
- **Pasif SSL/TLS & CVE İnceleme:** Açık port ve cihazlarda öz-imzalı modem sertifikaları dahil SSL/TLS özeti + `searchsploit --json` üzerinden pasif CVE eşleştirme.
- **`.cxc` Proje & Raporlama:** Tüm topoloji oturumunu `.cxc` olarak kaydetme/açma ve topoloji görselli **HTML Değerlendirme Raporu** dışa aktarma.

## Kısayollar

| Kısayol | İşlev |
| --- | --- |
| `Ctrl+S` | Projeyi Kaydet (`.cxc`) |
| `Ctrl+O` | Proje Aç (`.cxc`) |
| `Ctrl+L` | Seçili Yerleşimi Uygula |
| `Ctrl+F` | Varlık / Düğüm Ara |
| `F5` | Taramayı Başlat |

## Yasal Uyarı

Bu araç yalnızca yetkili olduğunuz kendi ağlarınızda ve sistemlerinizde teşhis, envanter ve güvenlik denetimi amacıyla kullanılmak üzere tasarlanmıştır.
