"""Neon Maltego Graph items: custom vector icons, NodeItem, EdgeItem, and pan/zoom View."""

from __future__ import annotations

import math
from typing import Any, List

from core.models import ENTITY_STYLES, EntityData
from core.qt_compat import (
    QApplication,
    QBrush,
    QColor,
    QFont,
    QFontMetrics,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsScene,
    QGraphicsView,
    QMenu,
    QPainter,
    QPainterPath,
    QPen,
    QPointF,
    QPolygonF,
    QRectF,
    Qt,
)


def draw_device_icon(painter: QPainter, rect: QRectF, icon_type: str, fg: QColor) -> None:
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(fg, 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)

    cx = rect.center().x()
    cy = rect.center().y()

    if icon_type == "modem":
        painter.drawRoundedRect(QRectF(cx - 12, cy + 1, 24, 9), 2, 2)
        painter.drawLine(QPointF(cx - 7, cy + 1), QPointF(cx - 7, cy - 9))
        painter.drawLine(QPointF(cx + 7, cy + 1), QPointF(cx + 7, cy - 9))
        painter.drawArc(QRectF(cx - 4, cy - 12, 8, 8), 30 * 16, 120 * 16)
        painter.setBrush(fg)
        painter.drawEllipse(QPointF(cx - 6, cy + 5.5), 1.3, 1.3)
        painter.drawEllipse(QPointF(cx, cy + 5.5), 1.3, 1.3)
        painter.drawEllipse(QPointF(cx + 6, cy + 5.5), 1.3, 1.3)
    elif icon_type == "phone":
        painter.drawRoundedRect(QRectF(cx - 8, cy - 13, 16, 26), 3, 3)
        painter.drawRect(QRectF(cx - 5.5, cy - 9, 11, 16))
        painter.setBrush(fg)
        painter.drawEllipse(QPointF(cx, cy + 10), 1.2, 1.2)
    elif icon_type in ("pc", "host"):
        painter.drawRoundedRect(QRectF(cx - 12, cy - 10, 24, 15), 2, 2)
        painter.drawLine(QPointF(cx, cy + 5), QPointF(cx, cy + 10))
        painter.drawLine(QPointF(cx - 7, cy + 10), QPointF(cx + 7, cy + 10))
    elif icon_type == "exit_node":
        painter.drawEllipse(QPointF(cx, cy), 10, 10)
        painter.drawLine(QPointF(cx - 10, cy), QPointF(cx + 10, cy))
        painter.drawEllipse(QPointF(cx, cy), 4.5, 10)
    elif icon_type == "network":
        painter.drawEllipse(QPointF(cx, cy - 8), 3.5, 3.5)
        painter.drawEllipse(QPointF(cx - 9, cy + 7), 3.5, 3.5)
        painter.drawEllipse(QPointF(cx + 9, cy + 7), 3.5, 3.5)
        painter.drawLine(QPointF(cx, cy - 4.5), QPointF(cx - 7, cy + 4))
        painter.drawLine(QPointF(cx, cy - 4.5), QPointF(cx + 7, cy + 4))
    elif icon_type == "vuln":
        poly = QPolygonF([QPointF(cx, cy - 11), QPointF(cx + 11, cy + 9), QPointF(cx - 11, cy + 9)])
        painter.drawPolygon(poly)
        painter.drawLine(QPointF(cx, cy - 4), QPointF(cx, cy + 2))
        painter.drawPoint(QPointF(cx, cy + 6))
    else:
        painter.setFont(QFont("DejaVu Sans Mono", 8, QFont.Weight.Bold))
        lbl = "OS" if icon_type == "os" else "SVC"
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, lbl)

    painter.restore()


class EdgeItem(QGraphicsPathItem):
    def __init__(self, source_node: "NodeItem", target_node: "NodeItem", label: str = "") -> None:
        super().__init__()
        self.source_node = source_node
        self.target_node = target_node
        self.label = label
        self.setZValue(-1)
        self._pen = QPen(QColor("#00b4d8"), 1.7, Qt.PenStyle.SolidLine)
        self._pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        self.setPen(self._pen)
        self.update_path()

    def update_path(self) -> None:
        p1 = self.source_node.center_pos()
        p2 = self.target_node.center_pos()
        dx = p2.x() - p1.x()
        dy = p2.y() - p1.y()

        path = QPainterPath(p1)
        ctrl1 = QPointF(p1.x() + dx * 0.45, p1.y())
        ctrl2 = QPointF(p2.x() - dx * 0.45, p2.y())
        if abs(dx) < 40:
            ctrl1 = QPointF(p1.x(), p1.y() + dy * 0.45)
            ctrl2 = QPointF(p2.x(), p2.y() - dy * 0.45)
        path.cubicTo(ctrl1, ctrl2, p2)
        self.setPath(path)

    def paint(self, painter: QPainter, option: Any, widget: Any = None) -> None:
        painter.save()
        glow_pen = QPen(QColor(0, 245, 212, 38), 5.0, Qt.PenStyle.SolidLine)
        glow_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(glow_pen)
        painter.drawPath(self.path())
        painter.restore()

        super().paint(painter, option, widget)

        if self.label:
            mid = self.path().pointAtPercent(0.5)
            painter.save()
            painter.setFont(QFont("DejaVu Sans Mono", 8, QFont.Weight.Bold))
            fm = QFontMetrics(painter.font())
            tw = fm.horizontalAdvance(self.label) + 10
            th = fm.height() + 3
            rect = QRectF(mid.x() - tw / 2, mid.y() - th / 2, tw, th)
            painter.setBrush(QColor("#060a12"))
            painter.setPen(QPen(QColor("#00f5d4"), 0.8))
            painter.drawRoundedRect(rect, 3, 3)
            painter.setPen(QColor("#00f5d4"))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, self.label)
            painter.restore()


class NodeItem(QGraphicsItem):
    WIDTH = 212
    HEIGHT = 68

    def __init__(
        self,
        data: EntityData,
        on_select_cb: Any,
        on_transform_cb: Any,
        on_inspect_cb: Any = None,
        on_cve_lookup_cb: Any = None,
        on_toggle_collapse_cb: Any = None,
        on_ssl_lookup_cb: Any = None,
    ) -> None:
        super().__init__()
        self.data = data
        self.on_select_cb = on_select_cb
        self.on_transform_cb = on_transform_cb
        self.on_inspect_cb = on_inspect_cb
        self.on_cve_lookup_cb = on_cve_lookup_cb
        self.on_toggle_collapse_cb = on_toggle_collapse_cb
        self.on_ssl_lookup_cb = on_ssl_lookup_cb
        self.edges: List[EdgeItem] = []
        self.collapsed: bool = False
        self.hidden_child_count: int = 0

        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges, True)
        self.setCursor(Qt.CursorShape.OpenHandCursor)

    def boundingRect(self) -> QRectF:
        return QRectF(-6, -6, self.WIDTH + 12, self.HEIGHT + 12)

    def center_pos(self) -> QPointF:
        return self.pos() + QPointF(self.WIDTH / 2, self.HEIGHT / 2)

    def itemChange(self, change: QGraphicsItem.GraphicsItemChange, value: Any) -> Any:
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            for edge in self.edges:
                edge.update_path()
        elif change == QGraphicsItem.GraphicsItemChange.ItemSelectedHasChanged and value:
            self.on_select_cb(self.data)
        return super().itemChange(change, value)

    def paint(self, painter: QPainter, option: Any, widget: Any = None) -> None:
        style = ENTITY_STYLES.get(self.data.entity_type, ENTITY_STYLES["host"])
        accent = QColor(style["color"])
        bg = QColor(style["bg"])

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(1, 1, self.WIDTH - 2, self.HEIGHT - 2)

        glow_alpha = 105 if self.isSelected() else 36
        for extra, alpha in ((5, glow_alpha // 2), (2.5, glow_alpha)):
            gcol = QColor(accent)
            gcol.setAlpha(alpha)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(gcol, extra))
            painter.drawRoundedRect(rect.adjusted(-1, -1, 1, 1), 9, 9)

        border_color = QColor("#ffffff") if self.isSelected() else accent
        border_width = 2.2 if self.isSelected() else 1.5

        painter.setBrush(QBrush(bg))
        painter.setPen(QPen(border_color, border_width))
        painter.drawRoundedRect(rect, 8, 8)

        badge_rect = QRectF(10, 14, 40, 40)
        painter.setBrush(QBrush(accent))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawRoundedRect(badge_rect, 6, 6)

        draw_device_icon(painter, badge_rect, style["icon_type"], QColor("#04060b"))

        painter.setPen(accent)
        painter.setFont(QFont("DejaVu Sans Mono", 7, QFont.Weight.Bold))
        painter.drawText(QRectF(58, 9, self.WIDTH - 96, 14), Qt.AlignmentFlag.AlignLeft, style["label"])

        if self.collapsed and self.hidden_child_count > 0:
            pill_rect = QRectF(self.WIDTH - 46, 7, 38, 15)
            painter.setBrush(QColor("#0a1929"))
            painter.setPen(QPen(QColor("#00f5d4"), 1.0))
            painter.drawRoundedRect(pill_rect, 4, 4)
            painter.setPen(QColor("#00f5d4"))
            painter.setFont(QFont("DejaVu Sans Mono", 7, QFont.Weight.Bold))
            painter.drawText(pill_rect, Qt.AlignmentFlag.AlignCenter, f"+{self.hidden_child_count}")

        painter.setPen(QColor("#ffffff"))
        painter.setFont(QFont("DejaVu Sans Mono", 9, QFont.Weight.Bold))
        fm_title = QFontMetrics(painter.font())
        elided_title = fm_title.elidedText(self.data.title, Qt.TextElideMode.ElideRight, self.WIDTH - 68)
        painter.drawText(QRectF(58, 24, self.WIDTH - 68, 20), Qt.AlignmentFlag.AlignLeft, elided_title)

        painter.setPen(QColor("#8ab4d8"))
        painter.setFont(QFont("DejaVu Sans Mono", 8))
        fm_sub = QFontMetrics(painter.font())
        elided_sub = fm_sub.elidedText(self.data.subtitle, Qt.TextElideMode.ElideRight, self.WIDTH - 68)
        painter.drawText(QRectF(58, 44, self.WIDTH - 68, 16), Qt.AlignmentFlag.AlignLeft, elided_sub)

    def contextMenuEvent(self, event: Any) -> None:
        self.setSelected(True)
        menu = QMenu()
        etype = self.data.entity_type

        if etype in ("network", "modem", "phone", "pc", "host", "exit_node"):
            if self.on_toggle_collapse_cb is not None and etype in ("modem", "phone", "pc", "host"):
                if self.collapsed:
                    c_lbl = f"▸ Daha Fazla Göster (+{self.hidden_child_count} Alt Düğüm)"
                else:
                    c_lbl = "▾ Daha Az Göster (Alt Düğümleri Gizle)"
                c_act = menu.addAction(c_lbl)
                c_act.triggered.connect(lambda: self.on_toggle_collapse_cb(self))
                menu.addSeparator()

            header = menu.addAction(f"Transforms: {self.data.target_value}")
            header.setEnabled(False)
            menu.addSeparator()

            transforms = [
                ("Quick Port Scan (-F -T4)", "-F -T4 -v"),
                ("Service & Version (-sV -T4)", "-sV -T4 -v"),
                ("OS Detection (-O -T4)", "-O -T4 -v"),
                ("SYN Stealth Scan (-sS -T4)", "-sS -T4 -v"),
                ("Aggressive + Traceroute (-A -T4)", "-A -T4 -v"),
                ("Traceroute / Exit Nodes (--traceroute)", "--traceroute -sn -v"),
                ("Vulnerability Scripts (--script vuln)", "-sV --script vuln -T4 -v"),
                ("All Ports (-p- -T4)", "-p- -T4 -v"),
            ]
            for label, flags in transforms:
                act = menu.addAction(label)
                act.triggered.connect(lambda _=False, f=flags: self.on_transform_cb(self.data.target_value, f))

            adv_menu = menu.addMenu("» İleri Düzey Taramalar")
            adv_transforms = [
                ("FIN Stealth (-sF -T4)", "-sF -T4 -v"),
                ("Xmas Tree (-sX -T4)", "-sX -T4 -v"),
                ("Null Scan (-sN -T4)", "-sN -T4 -v"),
                ("ACK Firewall Probe (-sA -T4)", "-sA -T4 -v"),
                ("Fragmented Stealth (-f -sS -T3)", "-f -sS -T3 -v"),
                ("TCP+UDP Top 50 (-sS -sU --top-ports 50)", "-sS -sU --top-ports 50 -sV -T4 -v"),
                ("HTTP/SSL Enum (-p 80,443,8080,8443)", "-sV --script http-title,ssl-cert,http-methods -p 80,443,8080,8443 -v"),
                ("SMB Audit (-p 139,445)", "-sV --script smb-os-discovery,smb2-security-mode -p 139,445 -v"),
                ("Paranoid Slow (-sS -T1 -f)", "-sS -T1 -f -v"),
            ]
            for label, flags in adv_transforms:
                act = adv_menu.addAction(label)
                act.triggered.connect(lambda _=False, f=flags: self.on_transform_cb(self.data.target_value, f))

            if self.on_ssl_lookup_cb is not None and etype in ("modem", "pc", "phone", "host", "exit_node"):
                menu.addSeparator()
                ssl_host_act = menu.addAction("◈ SSL Sertifika Özeti (443)")
                ssl_host_act.triggered.connect(lambda: self.on_ssl_lookup_cb(self.data))

            menu.addSeparator()
            custom_act = menu.addAction("Custom Nmap Transform...")
            custom_act.triggered.connect(lambda: self.on_transform_cb(self.data.target_value, "__CUSTOM__"))

        elif etype in ("port", "port_filtered", "port_closed"):
            host = self.data.properties.get("host", "")
            port = self.data.properties.get("port", "")
            header = menu.addAction(f"Port Transform: {host}:{port}")
            header.setEnabled(False)
            menu.addSeparator()

            a1 = menu.addAction(f"Default NSE & Version (-sV -sC -p {port})")
            a1.triggered.connect(lambda: self.on_transform_cb(host, f"-sV -sC -p {port} -v"))

            a2 = menu.addAction(f"Vuln Scripts (--script vuln -p {port})")
            a2.triggered.connect(lambda: self.on_transform_cb(host, f"-sV --script vuln -p {port} -v"))

            if self.on_cve_lookup_cb is not None:
                a3 = menu.addAction("[?] CVE / Advisory Ara (Searchsploit)")
                a3.triggered.connect(lambda: self.on_cve_lookup_cb(self.data))
            if self.on_ssl_lookup_cb is not None:
                a4 = menu.addAction(f"◈ SSL Sertifika Özeti ({port})")
                a4.triggered.connect(lambda: self.on_ssl_lookup_cb(self.data))

        menu.addSeparator()
        if self.on_inspect_cb is not None:
            insp_act = menu.addAction("◧ Detayları Tam Ekranda İncele")
            insp_act.triggered.connect(lambda: self.on_inspect_cb(self.data))
        copy_act = menu.addAction("Copy Target / Title")
        copy_act.triggered.connect(
            lambda: QApplication.clipboard().setText(self.data.target_value or self.data.title)
        )

        menu.exec(event.screenPos())

    def mouseDoubleClickEvent(self, event: Any) -> None:
        self.setSelected(True)
        self.on_select_cb(self.data)
        if self.on_inspect_cb is not None:
            self.on_inspect_cb(self.data)
        super().mouseDoubleClickEvent(event)


class MaltegoGraphView(QGraphicsView):
    def __init__(self, scene: QGraphicsScene) -> None:
        super().__init__(scene)
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setViewportUpdateMode(QGraphicsView.ViewportUpdateMode.FullViewportUpdate)

    def drawBackground(self, painter: QPainter, rect: QRectF) -> None:
        painter.fillRect(rect, QColor("#04060b"))
        grid = 36
        left = int(math.floor(rect.left() / grid) * grid)
        top = int(math.floor(rect.top() / grid) * grid)
        painter.setPen(QPen(QColor("#10243a"), 1.4))
        for x in range(left, int(rect.right()), grid):
            for y in range(top, int(rect.bottom()), grid):
                painter.drawPoint(x, y)

    def wheelEvent(self, event: Any) -> None:
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        self.scale(factor, factor)
