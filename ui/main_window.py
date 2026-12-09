"""Main window for CYBERGRAPH — clean, ordered eDEX-UI & Maltego Linux Suite."""

from __future__ import annotations

import base64
import datetime
import os
import shlex
import shutil
import uuid
from typing import Any, Dict, List, Optional, Tuple

from core.cve_lookup import lookup_advisories_for_service
from core.ssl_inspector import SslInspectWorker, format_ssl_report
from core.models import EDEX_NEON_STYLESHEET, ENTITY_STYLES, SCAN_PROFILES, EdgeData, EntityData
from core.network_utils import get_linux_network_info
from core.project_io import export_html_report, load_edexproj, save_edexproj
from core.pty_worker import PtyCommandWorker
from core.qt_compat import (
    QT_BINDING,
    QAction,
    QBuffer,
    QCheckBox,
    QColor,
    QComboBox,
    QDialog,
    QDockWidget,
    QFileDialog,
    QFrame,
    QGraphicsScene,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QIcon,
    QIODevice,
    QImage,
    QInputDialog,
    QKeySequence,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPainter,
    QPixmap,
    QPlainTextEdit,
    QPushButton,
    QRectF,
    QScrollArea,
    QShortcut,
    QStackedWidget,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QTimer,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
    Qt,
)
from core.xml_parser import parse_nmap_xml
from ui.graph_items import EdgeItem, MaltegoGraphView, NodeItem
from ui.layouts import apply_force_layout, apply_hierarchical_layout, apply_radial_layout
from ui.packet_monitor import PacketMonitorWidget
from ui.telemetry_hud import TelemetryHudWidget
from ui.terminal_widget import NeonTerminalWidget


class CxcFileDialog(QDialog):
    """Unified neon modal for .cxc Project Sessions and .cxc Assessment Reports."""

    def __init__(self, parent: "NmapMaltegoWindow") -> None:
        super().__init__(parent)
        self.win = parent
        self.setWindowTitle("CYBERGRAPH // .CXC Dosya İşlemleri")
        self.setFixedSize(560, 290)
        self.setStyleSheet(
            "QDialog { background-color: #050811; border: 2px solid #00f5d4; }"
            "QLabel { border: none; }"
        )

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        hdr = QLabel("DOSYA İŞLEMLERİ // .CXC ENGINE")
        hdr.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hdr.setStyleSheet("color: #00f5d4; font-size: 14px; font-weight: bold; letter-spacing: 2px;")
        root.addWidget(hdr)

        row = QHBoxLayout()
        row.setSpacing(14)

        # Left card: Project Session (.cxc)
        left_card = QFrame()
        left_card.setStyleSheet(
            "QFrame { background-color: #070d18; border: 1px solid #00f5d4; border-radius: 6px; padding: 10px; }"
        )
        ll = QVBoxLayout(left_card)
        lt = QLabel("PROJE OTURUMU (.cxc)")
        lt.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lt.setStyleSheet("color: #00f5d4; font-weight: bold; font-size: 12px;")
        ld = QLabel("Harita düzenini, tüm düğümleri ve tarama verilerini kaydet veya geri yükle.")
        ld.setWordWrap(True)
        ld.setStyleSheet("color: #8ab4d8; font-size: 11px;")

        btn_save_p = QPushButton("[↓] Proje Kaydet (.cxc)")
        btn_save_p.clicked.connect(lambda: (self.accept(), self.win.save_project()))
        btn_open_p = QPushButton("[↗] Proje Aç (.cxc)")
        btn_open_p.clicked.connect(lambda: (self.accept(), self.win.load_project()))

        ll.addWidget(lt)
        ll.addWidget(ld)
        ll.addStretch()
        ll.addWidget(btn_save_p)
        ll.addWidget(btn_open_p)
        row.addWidget(left_card)

        # Right card: Report Export (.cxc)
        right_card = QFrame()
        right_card.setStyleSheet(
            "QFrame { background-color: #070d18; border: 1px solid #ff2a85; border-radius: 6px; padding: 10px; }"
        )
        rl = QVBoxLayout(right_card)
        rt = QLabel("RAPOR DIŞA AKTAR (.cxc)")
        rt.setAlignment(Qt.AlignmentFlag.AlignCenter)
        rt.setStyleSheet("color: #ff2a85; font-weight: bold; font-size: 12px;")
        rd = QLabel("Topoloji görseli, cihaz envanteri ve bulguları içeren raporu dışa aktar.")
        rd.setWordWrap(True)
        rd.setStyleSheet("color: #8ab4d8; font-size: 11px;")

        btn_rep = QPushButton("[≡] Rapor Oluştur (.cxc)")
        btn_rep.setStyleSheet(
            "background-color: #290816; border: 1px solid #ff2a85; color: #ff2a85; padding: 6px; font-weight: bold;"
        )
        btn_rep.clicked.connect(lambda: (self.accept(), self.win.export_html()))

        btn_png = QPushButton("[▣] Haritayı PNG Kaydet")
        btn_png.clicked.connect(lambda: (self.accept(), self.win.export_png()))

        rl.addWidget(rt)
        rl.addWidget(rd)
        rl.addStretch()
        rl.addWidget(btn_rep)
        rl.addWidget(btn_png)
        row.addWidget(right_card)

        root.addLayout(row)


class NmapMaltegoWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.net_info = get_linux_network_info()
        self.setWindowTitle(f"CYBERGRAPH ({QT_BINDING}) — Linux Network Topology Suite")
        logo_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "cybergraph_logo.jpg")
        if os.path.exists(logo_path):
            self.setWindowIcon(QIcon(logo_path))
        self.setMinimumSize(820, 540)
        self.setStyleSheet(EDEX_NEON_STYLESHEET)

        self.nodes: Dict[str, NodeItem] = {}
        self.edges: List[EdgeItem] = []
        self.edge_keys: set[Tuple[str, str, str]] = set()
        self.worker: Optional[PtyCommandWorker] = None
        self.last_xml_path: str = ""
        self._all_collapsed: bool = False

        self._build_hud_and_nav()
        self._build_docks()

        sb = QStatusBar(self)
        self.setStatusBar(sb)
        self.telemetry = TelemetryHudWidget(self.net_info.get("iface", "eth0"), self)
        sb.addPermanentWidget(self.telemetry)
        sb.showMessage(
            f"[CYBERGRAPH READY] IP: {self.net_info['ip']} | GW: {self.net_info['gateway'] or 'N/A'}"
        )
        self._setup_shortcuts()

        self._hud_timer = QTimer(self)
        self._hud_timer.timeout.connect(self._update_clock)
        self._hud_timer.start(1000)

    def _build_hud_and_nav(self) -> None:
        container = QWidget()
        root_layout = QVBoxLayout(container)
        root_layout.setContentsMargins(6, 6, 6, 4)
        root_layout.setSpacing(6)

        # 1. SINGLE TOP HEADER BAR (Brand + 4 Tabs + Telemetry + Clock + .CXC + ⋮)
        hud_bar = QHBoxLayout()
        hud_bar.setSpacing(6)

        logo_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "cybergraph_logo.jpg")
        if os.path.exists(logo_path):
            mini_logo = QLabel()
            mini_logo.setPixmap(QPixmap(logo_path).scaled(24, 24, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
            hud_bar.addWidget(mini_logo)

        brand = QLabel("CYBERGRAPH")
        brand.setStyleSheet(
            "color: #00f5d4; font-size: 14px; font-weight: bold; letter-spacing: 2px; padding: 0 8px 0 2px;"
        )
        hud_bar.addWidget(brand)

        self.nav_btns: List[QPushButton] = []
        pages = [
            ("◈ Topoloji", 0),
            ("◉ Keşif", 1),
            ("▤ Envanter", 2),
            ("◧ Detaylar", 3),
            ("◫ Canlı Trafik", 4),
        ]
        for label, idx in pages:
            btn = QPushButton(label)
            btn.setObjectName("navBtn")
            btn.setCheckable(True)
            btn.setChecked(idx == 0)
            btn.clicked.connect(lambda _=False, i=idx: self._switch_page(i))
            hud_bar.addWidget(btn)
            self.nav_btns.append(btn)

        hud_bar.addStretch()



        self.clock_lbl = QLabel(datetime.datetime.now().strftime("%H:%M:%S"))
        self.clock_lbl.setStyleSheet(
            "color: #ff2a85; font-weight: bold; border: 1px solid #ff2a85; padding: 3px 8px; border-radius: 3px;"
        )
        hud_bar.addWidget(self.clock_lbl)

        cxc_btn = QPushButton("◈ .CXC")
        cxc_btn.setToolTip("Proje Kaydet / Aç (.cxc) ve Rapor Oluştur (.cxc)")
        cxc_btn.setStyleSheet(
            "QPushButton { background-color: #071824; border: 1px solid #00f5d4; color: #00f5d4; padding: 4px 10px; }"
            "QPushButton:hover { background-color: #00f5d4; color: #04060b; }"
        )
        cxc_btn.clicked.connect(lambda: CxcFileDialog(self).exec())
        hud_bar.addWidget(cxc_btn)

        self.more_btn = QPushButton("⋮")
        self.more_btn.setToolTip("Paneller ve Diğer İşlemler")
        self.more_btn.setFixedWidth(32)
        self.more_btn.setStyleSheet(
            "QPushButton { background-color: #070c16; border: 1px solid #00f5d4; color: #00f5d4; "
            "font-size: 16px; font-weight: bold; padding: 2px 6px; border-radius: 4px; }"
            "QPushButton:hover { background-color: #ff2a85; border-color: #ff2a85; color: #ffffff; }"
            "QPushButton::menu-indicator { image: none; }"
        )
        self.more_menu = QMenu(self.more_btn)
        self.more_btn.setMenu(self.more_menu)
        hud_bar.addWidget(self.more_btn)

        root_layout.addLayout(hud_bar)

        self.stack = QStackedWidget()

        # --- PAGE 0: Clean Single-Bar Topology Workspace ---
        page0 = QWidget()
        p0_layout = QVBoxLayout(page0)
        p0_layout.setContentsMargins(0, 0, 0, 0)
        p0_layout.setSpacing(4)

        action_bar = QFrame()
        action_bar.setStyleSheet(
            "QFrame { background-color: #070b14; border: 1px solid #162844; border-radius: 5px; }"
        )
        ab = QHBoxLayout(action_bar)
        ab.setContentsMargins(8, 5, 8, 5)
        ab.setSpacing(6)

        self.target_input = QLineEdit(self.net_info["cidr"])
        self.target_input.setPlaceholderText("Hedef IP / CIDR (ör: 192.168.1.0/24)")
        self.target_input.setMinimumWidth(140)
        self.target_input.setMaximumWidth(210)
        self.target_input.returnPressed.connect(self.start_toolbar_scan)
        ab.addWidget(self.target_input)

        self.profile_combo = QComboBox()
        self.profile_combo.setMaximumWidth(175)
        for name in SCAN_PROFILES:
            self.profile_combo.addItem(name)
        self.profile_combo.currentTextChanged.connect(self._on_profile_changed)
        ab.addWidget(self.profile_combo)

        self.flags_input = QLineEdit(SCAN_PROFILES[self.profile_combo.currentText()])
        self.flags_input.setMaximumWidth(150)
        self.flags_input.setVisible(False)
        ab.addWidget(self.flags_input)

        self.flags_toggle_btn = QPushButton("⚙")
        self.flags_toggle_btn.setToolTip("Özel Nmap Bayraklarını Göster/Gizle")
        self.flags_toggle_btn.setCheckable(True)
        self.flags_toggle_btn.setFixedWidth(28)
        self.flags_toggle_btn.toggled.connect(self.flags_input.setVisible)
        ab.addWidget(self.flags_toggle_btn)

        self.sudo_chk = QCheckBox("sudo")
        self.sudo_chk.setToolTip("Sudo şifresi alttaki PTY terminalden gizli istenir")
        ab.addWidget(self.sudo_chk)

        self.run_btn = QPushButton("▶ Tara")
        self.run_btn.setObjectName("runBtn")
        self.run_btn.clicked.connect(self.start_toolbar_scan)
        ab.addWidget(self.run_btn)

        self.stop_btn = QPushButton("■ Durdur")
        self.stop_btn.setObjectName("stopBtn")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_scan)
        ab.addWidget(self.stop_btn)

        ab.addStretch()

        self.layout_combo = QComboBox()
        self.layout_combo.addItems(["Radyal", "Hiyerarşik", "Fizik"])
        self.layout_combo.currentTextChanged.connect(lambda _: self.apply_selected_layout())
        ab.addWidget(self.layout_combo)

        fit_btn = QPushButton("Sığdır")
        fit_btn.clicked.connect(self.fit_graph)
        ab.addWidget(fit_btn)

        # Clean dropdown for Layer Filters instead of 6 separate buttons
        layers_btn = QPushButton("Katmanlar ▾")
        layers_menu = QMenu(layers_btn)
        self.layer_actions: Dict[str, QAction] = {}
        for key, label in (
            ("net", "Ağ / Exit Node"),
            ("dev", "Modem / PC / Telefon"),
            ("open", "Açık Portlar"),
            ("closed", "Kapalı / Filtreli Portlar"),
            ("vuln", "NSE / CVE Bulguları"),
        ):
            act = layers_menu.addAction(label)
            act.setCheckable(True)
            act.setChecked(True)
            act.toggled.connect(self._apply_layer_filters)
            self.layer_actions[key] = act
        layers_btn.setMenu(layers_menu)
        ab.addWidget(layers_btn)

        self.collapse_toggle_btn = QPushButton("▾ Daralt")
        self.collapse_toggle_btn.clicked.connect(self._toggle_all_devices)
        ab.addWidget(self.collapse_toggle_btn)

        p0_layout.addWidget(action_bar)

        self.scene = QGraphicsScene(self)
        self.scene.setSceneRect(-4000, -4000, 8000, 8000)
        self.view = MaltegoGraphView(self.scene)
        p0_layout.addWidget(self.view)
        self.stack.addWidget(page0)

        self.stack.addWidget(self._build_recon_hub_page())
        self.stack.addWidget(self._build_inventory_page())
        self.stack.addWidget(self._build_inspector_page())

        self.packet_monitor = PacketMonitorWidget(self.net_info.get("iface", "eth0"), self)
        self.packet_monitor.export_ips_requested.connect(self._add_traffic_ips_to_topology)
        self.stack.addWidget(self.packet_monitor)

        root_layout.addWidget(self.stack)
        self.setCentralWidget(container)

    def _build_recon_hub_page(self) -> QWidget:
        outer = QWidget()
        outer_layout = QVBoxLayout(outer)
        outer_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background-color: transparent; }")

        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(18, 16, 18, 18)
        layout.setSpacing(14)

        hdr = QLabel("◉ CYBERGRAPH // GENEL AĞ, MODEM VE SERVİS KEŞİF MERKEZİ")
        hdr.setStyleSheet("color: #00f5d4; font-size: 16px; font-weight: bold; letter-spacing: 2px;")
        layout.addWidget(hdr)

        desc = QLabel(
            "Tüm ağı keşfetmek, modem/ağ geçidi cihazlarını denetlemek veya belirli cihaz ve servislere "
            "odaklanmak için aşağıdaki genel bölümlerden bir tarama başlat."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #8ab4d8;")
        layout.addWidget(desc)

        cidr = self.net_info.get("cidr", "192.168.1.0/24")
        gw = self.net_info.get("gateway") or "192.168.1.1"

        def make_section_header(title: str, accent: str) -> QLabel:
            lbl = QLabel(title)
            lbl.setStyleSheet(
                f"color: {accent}; font-size: 13px; font-weight: bold; letter-spacing: 1px; "
                f"border-bottom: 1px solid {accent}; padding: 4px 0px; margin-top: 6px;"
            )
            return lbl

        def make_card(title: str, sub: str, btn_text: str, accent: str, callback: Any) -> QFrame:
            card = QFrame()
            card.setStyleSheet(
                f"QFrame {{ background-color: #070c16; border: 1px solid {accent}; border-radius: 6px; padding: 10px; }}"
            )
            cl = QVBoxLayout(card)
            cl.setSpacing(8)
            t = QLabel(title)
            t.setStyleSheet(f"color: {accent}; font-size: 13px; font-weight: bold; border: none;")
            t.setWordWrap(True)
            s = QLabel(sub)
            s.setWordWrap(True)
            s.setStyleSheet("color: #cbeaff; font-size: 12px; border: none;")
            b = QPushButton(btn_text)
            b.setStyleSheet(
                f"QPushButton {{ background-color: #091524; border: 1px solid {accent}; color: {accent}; "
                f"padding: 7px 10px; font-weight: bold; border-radius: 4px; }}"
                f"QPushButton:hover {{ background-color: #0e2238; }}"
            )
            b.clicked.connect(callback)
            cl.addWidget(t)
            cl.addWidget(s)
            cl.addStretch()
            cl.addWidget(b)
            return card

        # --- BÖLÜM 1: TÜM AĞ ---
        layout.addWidget(make_section_header(f"◈ TÜM AĞ KEŞFİ ({cidr})", "#00f5d4"))
        g1 = QGridLayout()
        g1.setSpacing(12)
        g1.addWidget(
            make_card(
                "Hızlı Ağ Haritası (Ping / ARP)",
                f"Alt ağdaki ({cidr}) tüm aktif bilgisayar, telefon, yazıcı ve IoT cihazlarını MAC/üretici bilgisiyle bulur.",
                "▶ Tüm Ağı Keşfet (-sn)",
                "#00f5d4",
                lambda: self._run_and_show_topology(cidr, "-sn -T4 -v"),
            ),
            0,
            0,
        )
        g1.addWidget(
            make_card(
                "Tüm Ağ Port & Servis Taraması",
                f"Yerel ağdaki ({cidr}) cihazların en yaygın açık portlarını ve çalışan servis sürümlerini topolojiye ekler.",
                "▶ Tüm Ağda Servis Tara (-sV -F)",
                "#00f5d4",
                lambda: self._run_and_show_topology(cidr, "-sV -F -T4 -v"),
            ),
            0,
            1,
        )
        g1.addWidget(
            make_card(
                "İşletim Sistemi & Ağ Çıkış Haritası",
                "Ağdaki tüm cihazların işletim sistemini (-O) tahmin eder ve çıkış rotasını (--traceroute) haritalar.",
                "▶ OS + Rota Tara (-O --traceroute)",
                "#00f5d4",
                lambda: self._run_and_show_topology(cidr, "-O --traceroute -F -T4 -v"),
            ),
            0,
            2,
        )
        layout.addLayout(g1)

        # --- BÖLÜM 2: MODEMLER & AĞ GEÇİTLERİ ---
        layout.addWidget(make_section_header(f"◈ MODEMLER & AĞ GEÇİTLERİ (Gateway: {gw})", "#ff9e00"))
        g2 = QGridLayout()
        g2.setSpacing(12)
        g2.addWidget(
            make_card(
                "Modem & Gateway Port Analizi",
                f"Varsayılan ağ geçidini ({gw}) web yönetim paneli, SSH, DNS ve yönlendirici servisleri için tarar.",
                f"▶ Modemi Tara ({gw})",
                "#ff9e00",
                lambda: self._run_and_show_topology(gw, "-sV -F -T4 -v"),
            ),
            0,
            0,
        )
        g2.addWidget(
            make_card(
                "Modem Yönetim & Kritik Port Denetimi",
                "Modemlerde sık açık kalan yönetim portlarını (21, 22, 23, 53, 80, 161, 443, 1900, 7547, 8080, 8443) kontrol eder.",
                "▶ Yönetim Portlarını Denetle",
                "#ff9e00",
                lambda: self._run_and_show_topology(
                    gw, "-sV -sC -p 21,22,23,53,80,161,443,1900,5000,7547,8080,8443 -T4 -v"
                ),
            ),
            0,
            1,
        )
        g2.addWidget(
            make_card(
                "Dış Çıkış & Modem Hop Rotası (Exit Node)",
                "Yerel modemden dış ağa çıkış yapan tüm yönlendirici (Exit Node / Hop) zincirini --traceroute ile çizer.",
                "▶ Exit Node Haritala",
                "#ff9e00",
                self._launch_exit_node_hunter,
            ),
            0,
            2,
        )
        layout.addLayout(g2)

        # --- BÖLÜM 3: CİHAZLAR, SERVİSLER & GÜVENLİK ---
        layout.addWidget(make_section_header("◈ CİHAZLAR, SERVİSLER & GÜVENLİK DENETİMİ", "#ff2a85"))
        g3 = QGridLayout()
        g3.setSpacing(12)
        g3.addWidget(
            make_card(
                "Cihaz & Sunucu Servis Denetimi",
                "Seçeceğin tek bir bilgisayar, sunucu veya tüm ağ üzerinde standart NSE scriptleri (-sC) ve sürüm taraması yapar.",
                "▶ Hedef / Ağ Servis Denetimi",
                "#ff2a85",
                lambda: self._launch_custom_target_scan("-sV -sC -T4 -v", "Servis & Script Taraması"),
            ),
            0,
            0,
        )
        g3.addWidget(
            make_card(
                "Zafiyet & Güvenlik Script Taraması",
                "Hedef cihaz, modem veya alt ağ üzerinde bilinen zafiyetleri (--script vuln) pasif olarak denetler.",
                "▶ Zafiyet Taraması (--script vuln)",
                "#ff2a85",
                lambda: self._launch_custom_target_scan("-sV --script vuln -T4 -v", "Zafiyet Taraması"),
            ),
            0,
            1,
        )
        g3.addWidget(
            make_card(
                "Kritik UDP Servis Keşfi",
                "DNS (53), DHCP (67/68), SNMP (161), NTP (123) ve mDNS (5353) gibi kritik UDP portlarını tarar.",
                "▶ Kritik UDP Tara (-sU)",
                "#ff2a85",
                lambda: self._launch_custom_target_scan("-sU --top-ports 30 -T4 -v", "Kritik UDP Taraması"),
            ),
            0,
            2,
        )
        layout.addLayout(g3)

        # --- HIZLI SSL / TLS SERTİFİKA ÖZETİ ÇUBUĞU ---
        ssl_bar = QFrame()
        ssl_bar.setStyleSheet(
            "QFrame { background-color: #070c16; border: 1px solid #00f5d4; border-radius: 6px; padding: 8px; }"
        )
        ssl_row = QHBoxLayout(ssl_bar)
        ssl_row.setSpacing(10)
        ssl_lbl = QLabel("◈ HIZLI SSL / TLS SERTİFİKA ÖZETİ:")
        ssl_lbl.setStyleSheet("color: #00f5d4; font-weight: bold; border: none;")
        ssl_row.addWidget(ssl_lbl)

        self.ssl_quick_input = QLineEdit()
        self.ssl_quick_input.setPlaceholderText("Hedef IP veya alan adı (ör. 192.168.1.1:443 veya example.com)")
        self.ssl_quick_input.setText(f"{gw}:443")
        ssl_row.addWidget(self.ssl_quick_input, stretch=1)

        ssl_go_btn = QPushButton("▶ SSL Sertifika Özeti Çek")
        ssl_go_btn.setStyleSheet(
            "QPushButton { background-color: #091524; border: 1px solid #00f5d4; color: #00f5d4; "
            "padding: 6px 12px; font-weight: bold; border-radius: 4px; }"
            "QPushButton:hover { background-color: #0e2238; }"
        )
        ssl_go_btn.clicked.connect(self._run_quick_ssl_from_hub)
        ssl_row.addWidget(ssl_go_btn)
        layout.addWidget(ssl_bar)

        layout.addStretch()
        scroll.setWidget(page)
        outer_layout.addWidget(scroll)
        return outer

    def _build_inventory_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        hdr_row = QHBoxLayout()
        hdr = QLabel("▤ TESPİT EDİLEN CİHAZLAR & SERVİSLER ENVANTERİ")
        hdr.setStyleSheet("color: #00f5d4; font-size: 14px; font-weight: bold;")
        hdr_row.addWidget(hdr)
        hdr_row.addStretch()

        self.inv_count_lbl = QLabel("Tespit Edilen Cihaz: 0  |  Port: 0  |  Bulgu: 0")
        self.inv_count_lbl.setStyleSheet(
            "color: #ff2a85; background-color: #070c16; border: 1px solid #ff2a85; "
            "border-radius: 4px; padding: 4px 10px; font-weight: bold;"
        )
        hdr_row.addWidget(self.inv_count_lbl)
        layout.addLayout(hdr_row)

        self.inv_table = QTableWidget(0, 5)
        self.inv_table.setHorizontalHeaderLabels(["Sınıf", "Başlık / IP", "Alt Bilgi / Vendor", "Hedef", "Durum"])
        self.inv_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.inv_table.cellDoubleClicked.connect(self._on_inventory_double_click)
        layout.addWidget(self.inv_table)
        return page

    def _build_inspector_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        top_row = QHBoxLayout()
        self.insp_header_lbl = QLabel("◧ SEÇİLİ VARLIK DETAYLARI (Bir düğüme çift tıklayın)")
        self.insp_header_lbl.setStyleSheet("color: #00f5d4; font-size: 15px; font-weight: bold;")
        top_row.addWidget(self.insp_header_lbl)
        top_row.addStretch()

        self.insp_ssl_btn = QPushButton("◈ SSL Sertifika Özeti")
        self.insp_ssl_btn.setStyleSheet(
            "QPushButton { border: 1px solid #00f5d4; color: #00f5d4; padding: 5px 10px; font-weight: bold; }"
        )
        self.insp_ssl_btn.clicked.connect(self._inspect_current_ssl)
        top_row.addWidget(self.insp_ssl_btn)

        back_btn = QPushButton("← Topolojiye Dön")
        back_btn.clicked.connect(lambda: self._switch_page(0))
        top_row.addWidget(back_btn)
        layout.addLayout(top_row)

        self.full_prop_table = QTableWidget(0, 2)
        self.full_prop_table.setHorizontalHeaderLabels(["Özellik", "Değer"])
        self.full_prop_table.setWordWrap(True)
        self.full_prop_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.full_prop_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.full_prop_table.verticalHeader().setVisible(False)
        layout.addWidget(self.full_prop_table, stretch=3)

        out_lbl = QLabel("NSE / CVE / Detaylı Çıktı:")
        out_lbl.setStyleSheet("color: #ff2a85; font-weight: bold;")
        layout.addWidget(out_lbl)

        self.full_raw_output_box = QPlainTextEdit()
        self.full_raw_output_box.setReadOnly(True)
        self.full_raw_output_box.setPlaceholderText("Seçili düğümün NSE / CVE çıktısı burada tam genişlikte görünür...")
        layout.addWidget(self.full_raw_output_box, stretch=2)
        return page

    def _build_docks(self) -> None:
        self.left_dock = QDockWidget("Varlıklar & Özet", self)
        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Düğüm ara (IP, port, modem)...")
        self.search_input.textChanged.connect(self._refresh_sidebar)
        left_layout.addWidget(self.search_input)

        self.entity_list = QListWidget()
        self.entity_list.itemClicked.connect(self._on_entity_list_clicked)
        left_layout.addWidget(self.entity_list)

        self.stats_label = QLabel("Modem: 0 | PC/Tel: 0 | Exit: 0 | Port: 0")
        self.stats_label.setStyleSheet("color: #00f5d4; padding: 4px; font-weight: bold;")
        left_layout.addWidget(self.stats_label)

        self.left_dock.setWidget(left_widget)
        self.addDockWidget(Qt.DockWidgetArea.LeftDockWidgetArea, self.left_dock)

        self.right_dock = QDockWidget("Özellik Denetçisi (Yan Panel)", self)
        right_widget = QWidget()
        right_layout = QVBoxLayout(right_widget)

        expand_btn = QPushButton("⤢ Tam Ekranda Aç")
        expand_btn.clicked.connect(lambda: self._switch_page(3))
        right_layout.addWidget(expand_btn)

        self.prop_tree = QTreeWidget()
        self.prop_tree.setHeaderLabels(["Özellik", "Değer"])
        self.prop_tree.setWordWrap(True)
        self.prop_tree.setColumnWidth(0, 95)
        right_layout.addWidget(self.prop_tree)

        self.raw_output_box = QPlainTextEdit()
        self.raw_output_box.setReadOnly(True)
        self.raw_output_box.setMaximumHeight(160)
        right_layout.addWidget(self.raw_output_box)

        self.right_dock.setWidget(right_widget)
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self.right_dock)

        self.left_dock.setMinimumWidth(170)
        self.right_dock.setMinimumWidth(180)

        self.bottom_dock = QDockWidget("CYBERGRAPH // İnteraktif Terminal (PTY)", self)
        self.terminal = NeonTerminalWidget(self)
        self.terminal.setMinimumHeight(110)
        self.terminal.setMaximumHeight(220)
        self.terminal.command_submitted.connect(self._on_terminal_input)
        self.packet_monitor.log_to_terminal.connect(self.terminal.append_output)
        self.packet_monitor.password_prompt.connect(self.terminal.set_password_mode)
        self.terminal.ctrl_c_clicked.connect(self._on_terminal_ctrl_c)
        self.bottom_dock.setWidget(self.terminal)
        self.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, self.bottom_dock)

        no_float = QDockWidget.DockWidgetFeature.DockWidgetClosable
        self.left_dock.setFeatures(no_float)
        self.right_dock.setFeatures(no_float)
        self.bottom_dock.setFeatures(no_float)

        self.left_dock.hide()
        self.right_dock.hide()

        self.resizeDocks([self.left_dock, self.right_dock], [220, 260], Qt.Orientation.Horizontal)
        self.resizeDocks([self.bottom_dock], [145], Qt.Orientation.Vertical)

        act_term = self.bottom_dock.toggleViewAction()
        act_term.setText("Alt Terminal (PTY)")
        act_left = self.left_dock.toggleViewAction()
        act_left.setText("Sol Varlık Listesi")
        act_right = self.right_dock.toggleViewAction()
        act_right.setText("Sağ Özellik Paneli")

        self.more_menu.addAction(act_term)
        self.more_menu.addAction(act_left)
        self.more_menu.addAction(act_right)
        self.more_menu.addSeparator()
        self.more_menu.addAction("+ Manuel Hedef Düğümü Ekle", self.add_manual_target_node)
        self.more_menu.addAction("Nmap XML İçe Aktar...", self.import_xml)
        self.more_menu.addAction("Son Nmap XML Kaydet (.xml)", self.export_xml)
        self.more_menu.addSeparator()
        self.more_menu.addAction("Grafiği Temizle", self.clear_graph)

    def _setup_shortcuts(self) -> None:
        QShortcut(QKeySequence("Ctrl+S"), self).activated.connect(self.save_project)
        QShortcut(QKeySequence("Ctrl+O"), self).activated.connect(self.load_project)
        QShortcut(QKeySequence("Ctrl+L"), self).activated.connect(self.apply_selected_layout)
        QShortcut(QKeySequence("Ctrl+F"), self).activated.connect(self._focus_entity_search)
        QShortcut(QKeySequence("F5"), self).activated.connect(self.start_toolbar_scan)

    def _focus_entity_search(self) -> None:
        self.left_dock.show()
        self.search_input.setFocus()
        self.search_input.selectAll()

    def _switch_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self.nav_btns):
            btn.setChecked(i == index)

    def _update_clock(self) -> None:
        self.clock_lbl.setText(datetime.datetime.now().strftime("%H:%M:%S"))

    def _run_and_show_topology(self, target: str, flags: str) -> None:
        self.target_input.setText(target)
        self.flags_input.setText(flags)
        self._switch_page(0)
        self.run_nmap(target, flags)

    def _launch_exit_node_hunter(self) -> None:
        target, ok = QInputDialog.getText(
            self, "Exit Node & Traceroute", "Çıkış düğümlerini izlemek için dış hedef:", text="1.1.1.1"
        )
        if ok and target.strip():
            self._run_and_show_topology(target.strip(), "--traceroute -sn -v")

    def _on_profile_changed(self, text: str) -> None:
        if text in SCAN_PROFILES:
            self.flags_input.setText(SCAN_PROFILES[text])
            if text == "Custom":
                self.flags_toggle_btn.setChecked(True)

    def add_manual_target_node(self) -> None:
        target = self.target_input.text().strip()
        if not target:
            target, ok = QInputDialog.getText(self, "Manuel Hedef", "IP, domain veya CIDR girin:")
            if not ok or not target.strip():
                return
            target = target.strip()
        etype = "network" if ("/" in target or "-" in target) else "host"
        eid = f"{'net' if etype == 'network' else 'host'}:{target}"
        ent = EntityData(
            entity_id=eid,
            entity_type=etype,
            title=target,
            subtitle="Manuel Hedef (Sağ tık → Transform)",
            target_value=target,
            properties={"target": target},
        )
        self.merge_graph_data([ent], [])
        self.apply_selected_layout()

    def start_toolbar_scan(self) -> None:
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "Hedef Boş", "Lütfen taranacak IP, domain veya ağ aralığı girin.")
            return
        flags = self.flags_input.text().strip() or "-F -T4 -v"
        self.run_nmap(target, flags)

    def on_node_transform(self, target: str, flags: str) -> None:
        if flags == "__CUSTOM__":
            custom, ok = QInputDialog.getText(
                self, "Özel Nmap Transform", f"{target} için Nmap bayrakları:", text="-sV -sC -T4 -v"
            )
            if not ok or not custom.strip():
                return
            flags = custom.strip()
        self.run_nmap(target, flags)

    def _run_quick_ssl_from_hub(self) -> None:
        raw = self.ssl_quick_input.text().strip()
        if not raw:
            return
        if ":" in raw and not raw.startswith("["):
            host_part, port_part = raw.rsplit(":", 1)
            try:
                port = int(port_part)
            except ValueError:
                host_part, port = raw, 443
        else:
            host_part, port = raw, 443
        self._start_ssl_inspect(host_part.strip(), port, entity=None)

    def _inspect_current_ssl(self) -> None:
        if hasattr(self, "_current_inspected_entity") and self._current_inspected_entity is not None:
            self.on_ssl_lookup(self._current_inspected_entity)
        else:
            target, ok = QInputDialog.getText(
                self, "SSL Sertifika Özeti", "Hedef IP veya alan adı:", text=self.net_info.get("gateway") or "192.168.1.1"
            )
            if ok and target.strip():
                self._start_ssl_inspect(target.strip(), 443, entity=None)

    def on_ssl_lookup(self, entity: EntityData) -> None:
        if entity.entity_type in ("port", "port_filtered", "port_closed"):
            host = entity.properties.get("host", "") or entity.target_value
            try:
                port = int(entity.properties.get("port", 443))
            except ValueError:
                port = 443
        else:
            host = entity.target_value or entity.properties.get("ip", "") or entity.title
            port = 443
        if not host:
            return
        self._start_ssl_inspect(host, port, entity=entity)

    def _start_ssl_inspect(self, host: str, port: int, entity: Optional[EntityData] = None) -> None:
        self.statusBar().showMessage(f"SSL/TLS sertifikası sorgulanıyor: {host}:{port}...")
        self.terminal.append_output(f"\n[*] SSL/TLS Sertifika Özeti çekiliyor: {host}:{port}\n")
        worker = SslInspectWorker(host, port, self)
        worker.finished_signal.connect(lambda info, ent=entity: self._on_ssl_inspect_finished(info, ent))
        self._ssl_worker = worker
        worker.start()

    def _on_ssl_inspect_finished(self, info: Dict[str, Any], entity: Optional[EntityData]) -> None:
        report = format_ssl_report(info)
        self.terminal.append_output(report)
        host = info.get("host", "")
        port = info.get("port", 443)
        if entity is not None:
            if info.get("ok"):
                entity.properties["ssl_tls"] = info.get("tls_version", "-")
                entity.properties["ssl_issuer"] = info.get("issuer", "-")
                entity.properties["ssl_expires"] = info.get("not_after", "-")
                entity.properties["ssl_http_server"] = info.get("http_server", "-")
            prev_out = str(entity.properties.get("output", "") or "")
            entity.properties["output"] = (prev_out + "\n\n" if prev_out else "") + report
            self._on_node_selected(entity)
            self._inspect_node_fullscreen(entity)
        else:
            self.insp_header_lbl.setText(f"◧ SSL SERTİFİKA ÖZETİ: {host}:{port}")
            self.full_prop_table.setRowCount(0)
            rows = [
                ("Hedef", f"{host}:{port}"),
                ("TLS Sürümü", str(info.get("tls_version", "-"))),
                ("Şifreleme", str(info.get("cipher", "-"))),
                ("Konu (Subject)", str(info.get("subject", "-"))),
                ("Veren (Issuer)", str(info.get("issuer", "-"))),
                ("Bitiş Tarihi", str(info.get("not_after", "-"))),
                ("HTTP Durum", str(info.get("http_status", "-"))),
                ("HTTP Sunucu", str(info.get("http_server", "-"))),
            ]
            for k, v in rows:
                r = self.full_prop_table.rowCount()
                self.full_prop_table.insertRow(r)
                self.full_prop_table.setItem(r, 0, QTableWidgetItem(k))
                self.full_prop_table.setItem(r, 1, QTableWidgetItem(v))
            self.full_raw_output_box.setPlainText(report)
            self._switch_page(3)
        self.statusBar().showMessage(f"SSL/TLS özeti hazır: {host}:{port}")

    def on_cve_lookup(self, data: EntityData) -> None:
        ents, edges, msg = lookup_advisories_for_service(
            host=str(data.properties.get("host", "")),
            port=str(data.properties.get("port", "")),
            proto=str(data.properties.get("protocol", "tcp")),
            product=str(data.properties.get("product", "")),
            version=str(data.properties.get("version", "")),
            service=str(data.properties.get("service", "")),
        )
        self.terminal.append_output(f"\n[*] CVE/Advisory Arama: {msg}\n")
        self.statusBar().showMessage(msg)
        if ents:
            self.merge_graph_data(ents, edges)
            self.apply_selected_layout()

    def run_nmap(self, target: str, flags: str) -> None:
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, "İşlem Aktif", "Şu anda terminalde çalışan bir işlem var.")
            return

        nmap_bin = shutil.which("nmap")
        if not nmap_bin:
            QMessageBox.critical(self, "Nmap Bulunamadı", "Sistemde 'nmap' bulunamadı. Kurulum: sudo apt install nmap")
            return

        try:
            flag_list = shlex.split(flags)
        except ValueError as exc:
            QMessageBox.warning(self, "Bayrak Hatası", f"Geçersiz bayrak sözdizimi: {exc}")
            return

        xml_dir = os.path.join(os.path.expanduser("~/.cache"), "nmap_maltego")
        os.makedirs(xml_dir, mode=0o755, exist_ok=True)
        xml_path = os.path.join(xml_dir, f"scan_{uuid.uuid4().hex[:10]}.xml")

        root_flags = {"-sS", "-sU", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX", "-O", "-A", "--traceroute", "-f"}
        needs_root = any(f in root_flags for f in flag_list)
        if needs_root and not self.sudo_chk.isChecked() and os.geteuid() != 0:
            self.sudo_chk.setChecked(True)
            self.terminal.append_output("[*] Root yetkisi gerektiren tarama algılandı, sudo etkinleştirildi.\n")

        cmd = [nmap_bin] + flag_list + ["-oX", xml_path, target]
        if (self.sudo_chk.isChecked() or needs_root) and os.geteuid() != 0:
            sudo_bin = shutil.which("sudo")
            if sudo_bin:
                cmd = [sudo_bin] + cmd

        self._launch_pty_worker(cmd, xml_path=xml_path, target=target)

    def _launch_pty_worker(self, cmd: List[str], xml_path: str = "", target: str = "") -> None:
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.terminal.set_active_process(True)
        self.terminal.append_output(f"\n$ {' '.join(shlex.quote(c) for c in cmd)}\n")
        self.statusBar().showMessage(f"Çalıştırılıyor: {' '.join(cmd[:4])}...")

        self.worker = PtyCommandWorker(cmd, xml_path=xml_path, parent=self)
        self.worker.output_chunk.connect(self.terminal.append_output)
        self.worker.password_prompt.connect(self.terminal.set_password_mode)
        self.worker.finished_signal.connect(lambda ok, xp, err: self._on_worker_finished(ok, xp, err, target))
        self.worker.start()

    def _on_terminal_input(self, text: str) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.write_input(text + "\n")
            return
        if self.packet_monitor.worker and self.packet_monitor.worker.isRunning():
            self.packet_monitor.write_input(text + "\n")
            return
        stripped = text.strip()
        if not stripped:
            return
        if stripped == "clear":
            self.terminal.clear_terminal()
            return
        shell = os.environ.get("SHELL", "/bin/bash")
        self._launch_pty_worker([shell, "-c", stripped])

    def _on_terminal_ctrl_c(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.send_sigint()
        elif self.packet_monitor.worker and self.packet_monitor.worker.isRunning():
            self.packet_monitor.stop_capture()

    def _add_traffic_ips_to_topology(self, ips: List[str]) -> None:
        ents = [
            EntityData(
                entity_id=f"host:{ip}",
                entity_type="host",
                title=ip,
                subtitle="Canlı Trafikten Eklendi",
                target_value=ip,
                properties={"ip": ip, "source": "live_traffic"},
            )
            for ip in ips
        ]
        self.merge_graph_data(ents, [])
        self.apply_selected_layout()
        self.fit_graph()
        self._switch_page(0)
        self.statusBar().showMessage(f"Canlı trafikten {len(ents)} IP topolojiye eklendi.")

    def stop_scan(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.statusBar().showMessage("İşlem durduruluyor...")

    def _on_worker_finished(self, success: bool, xml_path: str, err: str, target: str) -> None:
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.terminal.set_active_process(False)

        if xml_path and os.path.exists(xml_path) and os.path.getsize(xml_path) > 0:
            self.last_xml_path = xml_path
            try:
                ents, edges = parse_nmap_xml(
                    xml_path, source_target=target, default_gw=self.net_info.get("gateway", "")
                )
                self.merge_graph_data(ents, edges)
                self.apply_selected_layout()
                self.fit_graph()
                self.statusBar().showMessage(f"Tamamlandı: {len(ents)} düğüm, {len(edges)} bağlantı işlendi.")
            except Exception as exc:
                self.terminal.append_output(f"\n[!] XML ayrıştırma hatası: {exc}\n")
                self.statusBar().showMessage("XML ayrıştırma hatası.")
        elif target:
            self.statusBar().showMessage(err or "Tarama tamamlandı.")
        else:
            self.statusBar().showMessage("Komut tamamlandı." if success else (err or "Komut sonlandı."))

        if not success and err:
            self.terminal.append_output(f"\n[!] {err}\n")

    def merge_graph_data(self, entities: List[EntityData], edges: List[EdgeData]) -> None:
        for ent in entities:
            if ent.entity_id not in self.nodes:
                node = NodeItem(
                    ent,
                    self._on_node_selected,
                    self.on_node_transform,
                    self._inspect_node_fullscreen,
                    self.on_cve_lookup,
                    self.toggle_node_collapse,
                    self.on_ssl_lookup,
                )
                node.setPos(len(self.nodes) * 35 % 400, len(self.nodes) * 25 % 300)
                self.scene.addItem(node)
                self.nodes[ent.entity_id] = node
            else:
                existing = self.nodes[ent.entity_id]
                existing.data.properties.update(ent.properties)
                if ent.subtitle:
                    existing.data.subtitle = ent.subtitle
                if existing.data.entity_type == "host" and ent.entity_type in ("modem", "phone", "pc"):
                    existing.data.entity_type = ent.entity_type
                existing.update()

        for ed in edges:
            key = (ed.source_id, ed.target_id, ed.label)
            if key in self.edge_keys:
                continue
            src = self.nodes.get(ed.source_id)
            dst = self.nodes.get(ed.target_id)
            if src and dst:
                item = EdgeItem(src, dst, ed.label)
                src.edges.append(item)
                dst.edges.append(item)
                self.scene.addItem(item)
                self.edges.append(item)
                self.edge_keys.add(key)

        dev_count = sum(1 for n in self.nodes.values() if n.data.entity_type in ("modem", "phone", "pc", "host"))
        if dev_count > 15:
            for n in self.nodes.values():
                if n.data.entity_type in ("modem", "phone", "pc", "host"):
                    n.collapsed = True
        self._apply_layer_filters()
        self._refresh_sidebar()
        self._refresh_inventory()

    def apply_selected_layout(self) -> None:
        mode = self.layout_combo.currentText()
        if "Hiyerarşik" in mode:
            apply_hierarchical_layout(self.nodes, self.edges)
        elif "Fizik" in mode:
            apply_force_layout(self.nodes, self.edges)
        else:
            apply_radial_layout(self.nodes, self.edges)

    def toggle_node_collapse(self, node: NodeItem) -> None:
        node.collapsed = not node.collapsed
        self._apply_layer_filters()
        node.update()

    def _toggle_all_devices(self) -> None:
        self._all_collapsed = not self._all_collapsed
        self.collapse_toggle_btn.setText("▸ Genişlet" if self._all_collapsed else "▾ Daralt")
        for n in self.nodes.values():
            if n.data.entity_type in ("modem", "phone", "pc", "host"):
                n.collapsed = self._all_collapsed
                n.update()
        self._apply_layer_filters()

    def _apply_layer_filters(self) -> None:
        show_net = self.layer_actions["net"].isChecked()
        show_dev = self.layer_actions["dev"].isChecked()
        show_open = self.layer_actions["open"].isChecked()
        show_closed = self.layer_actions["closed"].isChecked()
        show_vuln = self.layer_actions["vuln"].isChecked()

        collapsed_hidden_ids: set[str] = set()
        for dev in self.nodes.values():
            if dev.data.entity_type not in ("modem", "phone", "pc", "host"):
                continue
            direct_children = [
                e.target_node
                for e in dev.edges
                if e.source_node is dev and e.target_node.data.entity_type in ("os", "port", "port_filtered", "port_closed", "vuln")
            ]
            dev.hidden_child_count = len(direct_children)
            if dev.collapsed:
                for ch in direct_children:
                    collapsed_hidden_ids.add(ch.data.entity_id)
                    for ge in ch.edges:
                        if ge.source_node is ch and ge.target_node.data.entity_type == "vuln":
                            collapsed_hidden_ids.add(ge.target_node.data.entity_id)
            dev.update()

        for node in self.nodes.values():
            t = node.data.entity_type
            vis = True
            if node.data.entity_id in collapsed_hidden_ids:
                vis = False
            elif t in ("network", "exit_node"):
                vis = show_net
            elif t in ("modem", "phone", "pc", "host", "os"):
                vis = show_dev
            elif t == "port":
                vis = show_open
            elif t in ("port_filtered", "port_closed"):
                vis = show_closed
            elif t == "vuln":
                vis = show_vuln
            node.setVisible(vis)

        for edge in self.edges:
            edge.setVisible(edge.source_node.isVisible() and edge.target_node.isVisible())

    def fit_graph(self) -> None:
        if self.nodes:
            rect = self.scene.itemsBoundingRect().adjusted(-80, -80, 80, 80)
            self.view.fitInView(rect, Qt.AspectRatioMode.KeepAspectRatio)

    def _refresh_sidebar(self) -> None:
        self.entity_list.clear()
        counts = {"modem": 0, "dev": 0, "exit": 0, "port": 0}
        query = self.search_input.text().strip().lower()

        for eid, node in sorted(self.nodes.items(), key=lambda x: x[1].data.entity_type):
            t = node.data.entity_type
            if t == "modem":
                counts["modem"] += 1
            elif t in ("phone", "pc", "host"):
                counts["dev"] += 1
            elif t == "exit_node":
                counts["exit"] += 1
            elif t.startswith("port"):
                counts["port"] += 1

            tag = ENTITY_STYLES.get(t, {}).get("label", "ENT").split()[0]
            label = f"[{tag}] {node.data.title} — {node.data.subtitle}"
            if query and query not in label.lower():
                continue
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, eid)
            self.entity_list.addItem(item)

        self.stats_label.setText(
            f"Modem: {counts['modem']} | PC/Tel: {counts['dev']} | Exit: {counts['exit']} | Port: {counts['port']}"
        )

    def _refresh_inventory(self) -> None:
        self.inv_table.setRowCount(0)
        dev_counts = {"modem": 0, "pc": 0, "phone": 0, "host": 0, "exit_node": 0}
        port_cnt = 0
        vuln_cnt = 0

        for eid, node in self.nodes.items():
            t = node.data.entity_type
            if t in dev_counts:
                dev_counts[t] += 1
            elif t.startswith("port"):
                port_cnt += 1
            elif t == "vuln":
                vuln_cnt += 1

            row = self.inv_table.rowCount()
            self.inv_table.insertRow(row)
            style = ENTITY_STYLES.get(t, {})
            c_item = QTableWidgetItem(style.get("label", t))
            c_item.setData(Qt.ItemDataRole.UserRole, eid)
            self.inv_table.setItem(row, 0, c_item)
            self.inv_table.setItem(row, 1, QTableWidgetItem(node.data.title))
            self.inv_table.setItem(row, 2, QTableWidgetItem(node.data.subtitle))
            self.inv_table.setItem(row, 3, QTableWidgetItem(node.data.target_value))
            self.inv_table.setItem(row, 4, QTableWidgetItem(str(node.data.properties.get("state", "-"))))

        total_devs = dev_counts["modem"] + dev_counts["pc"] + dev_counts["phone"] + dev_counts["host"]
        self.inv_count_lbl.setText(
            f"Tespit Edilen Cihaz: {total_devs} "
            f"(Modem: {dev_counts['modem']} | PC: {dev_counts['pc']} | Tel: {dev_counts['phone']} | Diğer: {dev_counts['host']})  "
            f"|  Exit Hop: {dev_counts['exit_node']}  |  Port: {port_cnt}  |  Bulgu: {vuln_cnt}"
        )

    def _on_inventory_double_click(self, row: int, _col: int) -> None:
        item = self.inv_table.item(row, 0)
        if not item:
            return
        eid = item.data(Qt.ItemDataRole.UserRole)
        node = self.nodes.get(eid)
        if node:
            self._switch_page(0)
            self.scene.clearSelection()
            node.setSelected(True)
            self.view.centerOn(node)
            self._on_node_selected(node.data)

    def _on_entity_list_clicked(self, item: QListWidgetItem) -> None:
        eid = item.data(Qt.ItemDataRole.UserRole)
        node = self.nodes.get(eid)
        if node:
            self._switch_page(0)
            self.scene.clearSelection()
            node.setSelected(True)
            self.view.centerOn(node)
            self._on_node_selected(node.data)

    def _inspect_node_fullscreen(self, data: EntityData) -> None:
        self._on_node_selected(data)
        self._switch_page(3)

    def _on_node_selected(self, data: EntityData) -> None:
        self.prop_tree.clear()
        self.full_prop_table.setRowCount(0)
        self.insp_header_lbl.setText(f"◧ {data.title}  [{data.entity_type.upper()}]")

        rows: List[Tuple[str, str]] = [
            ("Tip", data.entity_type),
            ("Başlık", data.title),
            ("Alt Bilgi", data.subtitle),
            ("Hedef", data.target_value),
        ]
        raw_out = ""
        for k, v in data.properties.items():
            if k == "output":
                raw_out = str(v)
                continue
            val_str = ", ".join(map(str, v)) if isinstance(v, list) else str(v)
            rows.append((str(k), val_str))

        for k, v in rows:
            self.prop_tree.addTopLevelItem(QTreeWidgetItem([k, v]))
            r = self.full_prop_table.rowCount()
            self.full_prop_table.insertRow(r)
            k_item = QTableWidgetItem(k)
            k_item.setForeground(QColor("#00f5d4"))
            self.full_prop_table.setItem(r, 0, k_item)
            self.full_prop_table.setItem(r, 1, QTableWidgetItem(v))

        self.full_prop_table.resizeRowsToContents()
        self.raw_output_box.setPlainText(raw_out)
        self.full_raw_output_box.setPlainText(raw_out)
        self.statusBar().showMessage(
            f"Seçili: {data.title} ({data.entity_type}) — Tam detay için düğüme çift tıklayın."
        )

    def clear_graph(self) -> None:
        self.scene.clear()
        self.nodes.clear()
        self.edges.clear()
        self.edge_keys.clear()
        self.prop_tree.clear()
        self.raw_output_box.clear()
        self.full_prop_table.setRowCount(0)
        self.full_raw_output_box.clear()
        self.insp_header_lbl.setText("◧ SEÇİLİ VARLIK DETAYLARI (Bir düğüme çift tıklayın)")
        self._refresh_sidebar()
        self._refresh_inventory()
        self.statusBar().showMessage("Grafik temizlendi.")

    def save_project(self) -> None:
        if not self.nodes:
            QMessageBox.information(self, "Boş Grafik", "Kaydedilecek düğüm bulunmuyor.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Proje Kaydet (.cxc)", "cybergraph_session.cxc", "CXC Proje (*.cxc)"
        )
        if path:
            save_edexproj(path, self.nodes, self.edges, self.net_info)
            self.statusBar().showMessage(f"Proje kaydedildi: {path}")

    def load_project(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Proje Aç (.cxc)", "", "CXC Proje (*.cxc *.edexproj)"
        )
        if not path:
            return
        try:
            data = load_edexproj(path)
            self.clear_graph()
            ents = [
                EntityData(
                    entity_id=n["id"],
                    entity_type=n["type"],
                    title=n["title"],
                    subtitle=n.get("subtitle", ""),
                    target_value=n.get("target", ""),
                    properties=n.get("properties", {}),
                )
                for n in data.get("nodes", [])
            ]
            edges = [EdgeData(e["source"], e["target"], e.get("label", "")) for e in data.get("edges", [])]
            self.merge_graph_data(ents, edges)
            for n in data.get("nodes", []):
                node = self.nodes.get(n["id"])
                if node:
                    node.setPos(float(n.get("x", 0)), float(n.get("y", 0)))
            for edge in self.edges:
                edge.update_path()
            self.fit_graph()
            self._switch_page(0)
            self.statusBar().showMessage(f"Proje yüklendi: {len(ents)} düğüm.")
        except Exception as exc:
            QMessageBox.critical(self, "Hata", f"Proje yüklenemedi: {exc}")

    def export_html(self) -> None:
        if not self.nodes:
            QMessageBox.information(self, "Boş Grafik", "Rapor oluşturmak için önce tarama yapın.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Rapor Kaydet (.cxc)", "cybergraph_report.cxc", "CXC Rapor (*.cxc);;HTML (*.html)"
        )
        if not path:
            return
        b64_img = ""
        try:
            rect = self.scene.itemsBoundingRect().adjusted(-40, -40, 40, 40)
            img = QImage(max(100, int(rect.width())), max(100, int(rect.height())), QImage.Format.Format_ARGB32)
            img.fill(QColor("#04060b"))
            p = QPainter(img)
            self.scene.render(p, QRectF(img.rect()), rect)
            p.end()
            buf = QBuffer()
            buf.open(QIODevice.OpenModeFlag.WriteOnly)
            img.save(buf, "PNG")
            b64_img = base64.b64encode(bytes(buf.data())).decode("ascii")
        except Exception:
            pass
        export_html_report(path, self.nodes, self.net_info, graph_png_b64=b64_img)
        self.statusBar().showMessage(f"Rapor kaydedildi: {path}")

    def export_png(self) -> None:
        if not self.nodes:
            return
        path, _ = QFileDialog.getSaveFileName(self, "PNG Olarak Kaydet", "cybergraph.png", "PNG (*.png)")
        if not path:
            return
        rect = self.scene.itemsBoundingRect().adjusted(-60, -60, 60, 60)
        img = QImage(int(rect.width()), int(rect.height()), QImage.Format.Format_ARGB32)
        img.fill(QColor("#04060b"))
        painter = QPainter(img)
        self.scene.render(painter, QRectF(img.rect()), rect)
        painter.end()
        img.save(path)
        self.statusBar().showMessage(f"PNG kaydedildi: {path}")

    def export_xml(self) -> None:
        if not self.last_xml_path or not os.path.exists(self.last_xml_path):
            QMessageBox.information(self, "XML Yok", "Henüz kaydedilmiş bir Nmap XML taraması yok.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Nmap XML Kaydet", "scan.xml", "XML (*.xml)")
        if path:
            shutil.copyfile(self.last_xml_path, path)
            self.statusBar().showMessage(f"XML kaydedildi: {path}")

    def import_xml(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Nmap XML Aç", "", "XML (*.xml)")
        if not path:
            return
        try:
            ents, edges = parse_nmap_xml(
                path, source_target=os.path.basename(path), default_gw=self.net_info.get("gateway", "")
            )
            self.last_xml_path = path
            self.merge_graph_data(ents, edges)
            self.apply_selected_layout()
            self.fit_graph()
            self._switch_page(0)
            self.statusBar().showMessage(f"XML içe aktarıldı: {len(ents)} düğüm.")
        except Exception as exc:
            QMessageBox.critical(self, "Hata", f"XML okunamadı: {exc}")
