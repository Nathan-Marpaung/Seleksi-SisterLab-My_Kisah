"""IDA-style graph view (bonus feature).

Three graphs share one renderer, exactly like IDA's graph window:

* **Call graph** -- one box per function for the whole binary, edges are
  `call`s / recovered tail-calls / unresolved indirect calls.
* **Function call graph** -- one function's own callers and callees, the
  view you drill into by clicking a node in the whole-binary graph.
* **Flow chart** -- the basic-block graph of the selected function, each
  box holding that block's real disassembly, with IDA's edge colours:
  green = conditional branch taken, red = the not-taken fallthrough,
  blue = unconditional jump / plain fallthrough.

Everything is drawn with plain `QGraphicsView`/`QGraphicsScene` items --
no external graph-drawing dependency.  Node placement and orthogonal
edge routing live in `graph_layout.py`; this module is only Qt.

Interaction mirrors IDA as well: mouse-wheel zoom anchored under the
cursor, click-drag to pan, `+`/`-`/`0`/`F` shortcuts, a draggable
"Graph overview" minimap in the corner, and drill-down navigation --
single click on a call-graph node opens that function's own graph,
double click opens its flow chart, Esc goes back to the whole binary.
"""
from __future__ import annotations

import math

from PySide6.QtCore import Qt, Signal, QRectF, QPointF, QSize
from PySide6.QtGui import (
    QPainter, QPen, QBrush, QColor, QPolygonF, QFont, QFontMetricsF,
    QPainterPath,
)
from PySide6.QtWidgets import (
    QGraphicsView, QGraphicsScene, QGraphicsItem, QFrame, QVBoxLayout, QLabel,
)

from ..core.cfg import build_cfg
from .graph_layout import Layout

# ---------------------------------------------------------------- palette
# IDA's classic light graph theme: pale-green blocks on near-white.
BG = QColor("#f2f2f2")
NODE_BG = QColor("#d6f5d6")
NODE_HDR = QColor("#b6e8b6")
NODE_BORDER = QColor("#4a7a4a")
ENTRY_BORDER = QColor("#1c4f8f")
EXT_BG = QColor("#fdf3c8")          # imported / PLT / external target
EXT_HDR = QColor("#f2e29a")
EXT_BORDER = QColor("#a08a34")
LIB_BG = QColor("#e6e6e6")
LIB_HDR = QColor("#d2d2d2")
LIB_BORDER = QColor("#8a8a8a")
SEL_BORDER = QColor("#e08a00")
SHADOW = QColor(0, 0, 0, 40)

C_ADDR = QColor("#7d7d7d")
C_MNEM = QColor("#000080")
C_OPS = QColor("#101010")
C_CAPTION = QColor("#005f5f")   # lines that carry no mnemonic
C_COMMENT = QColor("#6f7f6f")
C_TITLE = QColor("#14401f")

EDGE_COLORS = {
    "true": QColor("#008000"),      # conditional branch taken
    "false": QColor("#b00000"),     # conditional fallthrough
    "uncond": QColor("#0000c0"),    # jmp / plain fallthrough
    "call": QColor("#0000c0"),
    "tail": QColor("#b06000"),
    "indirect": QColor("#808080"),
}
DASHED_KINDS = {"tail", "indirect"}

PAD_X, PAD_Y = 7.0, 4.0
HEADER_H = 16.0
COL_GAP = 10.0
TEXT_LOD = 0.34                     # below this scale, boxes render blank

_FONTS = None


def _short(name: str, limit: int = 44) -> str:
    """Long mangled C++ names would otherwise stretch the whole layout."""
    return name if len(name) <= limit else name[:limit - 3] + "..."


def _fonts():
    """Fonts are created lazily -- QFont needs a live QApplication."""
    global _FONTS
    if _FONTS is None:
        body = QFont("Consolas", 8)
        body.setStyleHint(QFont.Monospace)
        title = QFont("Consolas", 8)
        title.setStyleHint(QFont.Monospace)
        title.setBold(True)
        _FONTS = (body, title, QFontMetricsF(body), QFontMetricsF(title))
    return _FONTS


class _NodeItem(QGraphicsItem):
    """One IDA-style box: title strip + monospace disassembly lines.

    A line is ``(address, mnemonic, operands, comment)``, laid out in
    three columns exactly like IDA's graph nodes; any field may be empty.
    """

    def __init__(self, key: int, title: str, lines: list[tuple], kind: str,
                 view: "CallGraphView", nav_addr: int | None = None,
                 full_name: str | None = None):
        super().__init__()
        self.key = key
        self.title = title
        self.full_name = full_name or title
        self.lines = lines
        self.kind = kind
        self.view = view
        self.nav_addr = nav_addr
        self.selected = False
        self._hover = False
        self._measure()
        self.setAcceptHoverEvents(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setZValue(2)
        self.setToolTip(self._tooltip())

    # ------------------------------------------------------------------
    def _measure(self) -> None:
        _body, _title, fmb, fmt = _fonts()
        self.line_h = fmb.height()
        self._addr_w = max((fmb.horizontalAdvance(l[0]) for l in self.lines), default=0.0)
        self._mnem_w = max((fmb.horizontalAdvance(l[1]) for l in self.lines), default=0.0)
        rest = 0.0
        for _a, m, ops, com in self.lines:
            w = fmb.horizontalAdvance(ops)
            if com:
                w += COL_GAP + fmb.horizontalAdvance("; " + com)
            rest = max(rest, w)
        content = self._addr_w + COL_GAP + self._mnem_w + COL_GAP + rest
        self.w = max(content, fmt.horizontalAdvance(self.title) + 14.0) + 2 * PAD_X
        self.h = HEADER_H + 2 * PAD_Y + self.line_h * max(len(self.lines), 1)

    def _tooltip(self) -> str:
        head = f"{self.full_name}\n{self.key:#x}"
        if self.kind == "extern":
            return head + "\n(imported / external)"
        return head

    def size(self) -> tuple[float, float]:
        return self.w, self.h

    def boundingRect(self) -> QRectF:
        return QRectF(-3, -3, self.w + 8, self.h + 8)

    # ------------------------------------------------------------------
    def _colors(self):
        if self.kind == "extern":
            return EXT_BG, EXT_HDR, EXT_BORDER
        if self.kind == "lib":
            return LIB_BG, LIB_HDR, LIB_BORDER
        if self.kind == "entry":
            return NODE_BG, NODE_HDR, ENTRY_BORDER
        return NODE_BG, NODE_HDR, NODE_BORDER

    def paint(self, painter: QPainter, option, widget=None) -> None:
        body, title_f, fmb, _fmt = _fonts()
        bg, hdr, border = self._colors()
        rect = QRectF(0, 0, self.w, self.h)

        painter.setPen(Qt.NoPen)
        painter.setBrush(QBrush(SHADOW))
        painter.drawRect(rect.translated(3, 3))

        painter.setBrush(QBrush(bg))
        painter.drawRect(rect)
        painter.setBrush(QBrush(hdr))
        painter.drawRect(QRectF(0, 0, self.w, HEADER_H))

        if self.selected:
            pen = QPen(SEL_BORDER, 2.4)
        elif self._hover:
            pen = QPen(border.darker(130), 1.8)
        else:
            pen = QPen(border, 1.6 if self.kind == "entry" else 1.0)
        painter.setPen(pen)
        painter.setBrush(Qt.NoBrush)
        painter.drawRect(rect)
        painter.setPen(QPen(border.lighter(115), 1.0))
        painter.drawLine(QPointF(0, HEADER_H), QPointF(self.w, HEADER_H))

        if painter.worldTransform().m11() < TEXT_LOD:
            return

        painter.setFont(title_f)
        painter.setPen(QPen(C_TITLE))
        painter.drawText(QRectF(PAD_X, 0, self.w - 2 * PAD_X, HEADER_H),
                         Qt.AlignVCenter | Qt.AlignLeft, self.title)

        painter.setFont(body)
        y = HEADER_H + PAD_Y
        x_mnem = PAD_X + self._addr_w + COL_GAP
        x_ops = x_mnem + self._mnem_w + COL_GAP
        for addr_txt, mnem, ops, com in self.lines:
            base = QRectF(0, y, self.w, self.line_h)
            if addr_txt:
                painter.setPen(QPen(C_ADDR))
                painter.drawText(base.adjusted(PAD_X, 0, 0, 0),
                                 Qt.AlignVCenter | Qt.AlignLeft, addr_txt)
            if mnem:
                painter.setPen(QPen(C_MNEM))
                painter.drawText(base.adjusted(x_mnem, 0, 0, 0),
                                 Qt.AlignVCenter | Qt.AlignLeft, mnem)
            ops_x = x_ops if mnem else x_mnem
            if ops:
                painter.setPen(QPen(C_OPS if mnem else C_CAPTION))
                painter.drawText(base.adjusted(ops_x, 0, 0, 0),
                                 Qt.AlignVCenter | Qt.AlignLeft, ops)
            if com:
                off = ops_x + fmb.horizontalAdvance(ops) + COL_GAP
                painter.setPen(QPen(C_COMMENT))
                painter.drawText(base.adjusted(off, 0, 0, 0),
                                 Qt.AlignVCenter | Qt.AlignLeft, "; " + com)
            y += self.line_h

    # ------------------------------------------------------------------
    def hoverEnterEvent(self, event):
        self._hover = True
        self.update()
        super().hoverEnterEvent(event)

    def hoverLeaveEvent(self, event):
        self._hover = False
        self.update()
        super().hoverLeaveEvent(event)

    # Mouse handling deliberately lives in the view (see
    # CallGraphView.mouseReleaseEvent): letting the item swallow the press
    # would kill click-drag panning that starts on top of a node, and a
    # press-based click fires while the user is only starting to pan.

    def set_selected(self, on: bool) -> None:
        if self.selected != on:
            self.selected = on
            self.update()


class _EdgeItem(QGraphicsItem):
    """An orthogonal polyline with an arrowhead, drawn in one item."""

    ARROW = 7.0

    def __init__(self, points: list[tuple], kind: str, is_back: bool):
        super().__init__()
        self.color = EDGE_COLORS.get(kind, EDGE_COLORS["uncond"])
        self.dashed = kind in DASHED_KINDS
        self.width = 1.4 if not is_back else 1.2

        path = QPainterPath(QPointF(*points[0]))
        for p in points[1:]:
            path.lineTo(QPointF(*p))
        self.path = path

        (x1, y1), (x2, y2) = points[-2], points[-1]
        ang = math.atan2(y2 - y1, x2 - x1)
        tip = QPointF(x2, y2)
        self.arrow = QPolygonF([
            tip,
            QPointF(x2 - self.ARROW * math.cos(ang - math.pi / 7),
                    y2 - self.ARROW * math.sin(ang - math.pi / 7)),
            QPointF(x2 - self.ARROW * math.cos(ang + math.pi / 7),
                    y2 - self.ARROW * math.sin(ang + math.pi / 7)),
        ])
        self._bounds = path.boundingRect().united(
            self.arrow.boundingRect()).adjusted(-4, -4, 4, 4)
        self.setZValue(1)

    def boundingRect(self) -> QRectF:
        return self._bounds

    def paint(self, painter: QPainter, option, widget=None) -> None:
        pen = QPen(self.color, self.width)
        pen.setJoinStyle(Qt.MiterJoin)
        if self.dashed:
            pen.setStyle(Qt.DashLine)
        painter.setPen(pen)
        painter.setBrush(Qt.NoBrush)
        painter.drawPath(self.path)
        painter.setPen(QPen(self.color, 1.0))
        painter.setBrush(QBrush(self.color))
        painter.drawPolygon(self.arrow)


class _MiniView(QGraphicsView):
    """The minimap itself: whole scene fitted, viewport rectangle on top."""

    def __init__(self, main: "CallGraphView", parent=None):
        super().__init__(parent)
        self.main = main
        self.setScene(main.scene())
        self.setFrameShape(QFrame.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setRenderHint(QPainter.Antialiasing, False)
        self.setBackgroundBrush(QBrush(QColor("#ffffff")))
        self.setInteractive(False)
        self.setCursor(Qt.CrossCursor)

    def refresh(self) -> None:
        rect = self.scene().sceneRect()
        if rect.isValid() and not rect.isEmpty():
            self.fitInView(rect, Qt.KeepAspectRatio)
        self.viewport().update()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.refresh()

    def drawForeground(self, painter: QPainter, rect: QRectF) -> None:
        vp = self.main.visible_scene_rect()
        painter.setBrush(QBrush(QColor(70, 130, 220, 40)))
        painter.setPen(QPen(QColor("#1c4f8f"), 0))
        painter.drawRect(vp)

    def _jump(self, event) -> None:
        self.main.centerOn(self.mapToScene(event.position().toPoint()))
        self.viewport().update()

    def mousePressEvent(self, event):
        self._jump(event)

    def mouseMoveEvent(self, event):
        if event.buttons() & Qt.LeftButton:
            self._jump(event)

    def wheelEvent(self, event):
        event.ignore()


class _OverviewPanel(QFrame):
    """IDA's floating 'Graph overview' panel, docked bottom-right."""

    def __init__(self, main: "CallGraphView"):
        super().__init__(main)
        self.setFrameShape(QFrame.StyledPanel)
        self.setStyleSheet(
            "QFrame { background: #ffffff; border: 1px solid #9a9a9a; }"
            "QLabel { background: #dcdcdc; color: #202020; border: none;"
            " padding: 2px 4px; font-size: 10px; }"
        )
        lay = QVBoxLayout(self)
        lay.setContentsMargins(1, 1, 1, 1)
        lay.setSpacing(0)
        lay.addWidget(QLabel("Graph overview"))
        self.mini = _MiniView(main, self)
        lay.addWidget(self.mini)
        self.resize(QSize(230, 165))

    def refresh(self) -> None:
        self.mini.refresh()


class CallGraphView(QGraphicsView):
    node_clicked = Signal(int)      # single click on a node (drill down)
    node_activated = Signal(int)    # double click on a node (open its flow chart)
    back_requested = Signal()       # Esc: back out to the whole-binary graph

    MODE_CALL = "callgraph"         # whole binary
    MODE_FUNC = "funcgraph"         # one function's callers/callees
    MODE_FLOW = "flowchart"         # one function's basic blocks

    def __init__(self, parent=None):
        super().__init__(parent)
        self._scene = QGraphicsScene(self)
        self.setScene(self._scene)
        self.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setResizeAnchor(QGraphicsView.AnchorViewCenter)
        self.setViewportUpdateMode(QGraphicsView.SmartViewportUpdate)
        self.setBackgroundBrush(QBrush(BG))
        self.setFocusPolicy(Qt.StrongFocus)

        self.mode = self.MODE_CALL
        self._nodes: dict[int, _NodeItem] = {}
        self._zoom = 1.0
        self._needs_fit = False
        self._press_pos = None

        self._overview = _OverviewPanel(self)
        self.horizontalScrollBar().valueChanged.connect(self._sync_overview)
        self.verticalScrollBar().valueChanged.connect(self._sync_overview)

    # ------------------------------------------------------------ zoom
    MIN_ZOOM, MAX_ZOOM = 0.05, 4.0

    def _apply_zoom(self, factor: float) -> None:
        new = self._zoom * factor
        if not (self.MIN_ZOOM <= new <= self.MAX_ZOOM):
            return
        self._zoom = new
        self.scale(factor, factor)
        self._sync_overview()

    def wheelEvent(self, event):
        self._apply_zoom(1.15 if event.angleDelta().y() > 0 else 1 / 1.15)

    def zoom_in(self):
        self._apply_zoom(1.2)

    def zoom_out(self):
        self._apply_zoom(1 / 1.2)

    def zoom_reset(self):
        self.resetTransform()
        self._zoom = 1.0
        self._sync_overview()

    def zoom_fit(self):
        rect = self._scene.sceneRect()
        if not rect.isValid() or rect.isEmpty():
            return
        self.fitInView(rect, Qt.KeepAspectRatio)
        self._zoom = self.transform().m11()
        if self._zoom > 1.0:                     # never blow a small graph up
            self.resetTransform()
            self._zoom = 1.0
        self._sync_overview()

    def keyPressEvent(self, event):
        key = event.key()
        if key in (Qt.Key_Plus, Qt.Key_Equal):
            self.zoom_in()
        elif key == Qt.Key_Minus:
            self.zoom_out()
        elif key == Qt.Key_0:
            self.zoom_reset()
        elif key == Qt.Key_F:
            self.zoom_fit()
        elif key == Qt.Key_Escape:
            self.back_requested.emit()
        else:
            super().keyPressEvent(event)

    # ------------------------------------------------------ mouse/click
    CLICK_SLOP = 4      # a press+release further apart than this was a pan

    def _node_at(self, view_pos) -> "_NodeItem | None":
        for item in self.items(view_pos):
            if isinstance(item, _NodeItem):
                return item
        return None

    def mousePressEvent(self, event):
        self._press_pos = event.position().toPoint()
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event):
        super().mouseReleaseEvent(event)
        press, self._press_pos = self._press_pos, None
        pos = event.position().toPoint()
        if press is None or (pos - press).manhattanLength() > self.CLICK_SLOP:
            return                                  # that was a pan, not a click
        node = self._node_at(pos)
        if node is None:
            return
        self.select_node(node.key)
        if node.nav_addr is not None and self.mode != self.MODE_FLOW:
            self.node_clicked.emit(node.nav_addr)

    def mouseDoubleClickEvent(self, event):
        node = self._node_at(event.position().toPoint())
        if node is not None and node.nav_addr is not None:
            self.select_node(node.key)
            self.node_activated.emit(node.nav_addr)
            return
        super().mouseDoubleClickEvent(event)

    # -------------------------------------------------------- overview
    def visible_scene_rect(self) -> QRectF:
        return self.mapToScene(self.viewport().rect()).boundingRect()

    def _sync_overview(self) -> None:
        if self._overview.isVisible():
            self._overview.mini.viewport().update()

    def set_overview_visible(self, on: bool) -> None:
        self._overview.setVisible(on)
        if on:
            self._overview.refresh()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._place_overview()
        self._fit_if_pending()
        self._sync_overview()

    def showEvent(self, event):
        super().showEvent(event)
        self._place_overview()
        self._fit_if_pending()

    def _fit_if_pending(self) -> None:
        """A graph built while the tab was hidden gets fitted once it is shown."""
        if self._needs_fit and self.viewport().width() > 50:
            self._needs_fit = False
            self.zoom_fit()

    def _place_overview(self) -> None:
        m = 12
        w, h = self._overview.width(), self._overview.height()
        self._overview.move(max(m, self.viewport().width() - w - m),
                            max(m, self.viewport().height() - h - m))

    # ----------------------------------------------------------- build
    def _reset_scene(self) -> None:
        self._scene.clear()
        self._nodes.clear()

    def _empty(self, message: str) -> None:
        self._reset_scene()
        body, _title, _fmb, _fmt = _fonts()
        item = self._scene.addText(message, body)
        item.setDefaultTextColor(QColor("#707070"))
        self._scene.setSceneRect(self._scene.itemsBoundingRect().adjusted(-40, -40, 40, 40))
        self._needs_fit = False
        self.zoom_reset()
        self._overview.refresh()

    def _finish(self, nodes: list[_NodeItem], edges: list[tuple],
                roots: list[int]) -> None:
        """Run the layout for already-created items and drop them in the scene."""
        sizes = {n.key: n.size() for n in nodes}
        pos, routes = Layout(sizes, edges, roots).run()
        for n in nodes:
            x, y = pos.get(n.key, (0.0, 0.0))
            n.setPos(x, y)
            self._scene.addItem(n)
            self._nodes[n.key] = n
        for points, kind, is_back in routes:
            self._scene.addItem(_EdgeItem(points, kind, is_back))
        self._scene.setSceneRect(
            self._scene.itemsBoundingRect().adjusted(-60, -60, 60, 60))
        self.resetTransform()
        self._zoom = 1.0
        self._needs_fit = True
        self._fit_if_pending()
        self._overview.refresh()
        self._place_overview()

    # -- function-level graphs -----------------------------------------
    def _func_node(self, g, n: int, center: bool = False) -> _NodeItem:
        """One box in a call graph: name, address, and its xref counts."""
        data = g.nodes[n]
        name = data.get("name", f"sub_{n:x}")
        external = data.get("external", False)
        is_lib = data.get("is_library", False)
        kind = "entry" if center else (
            "extern" if external else ("lib" if is_lib else "func"))
        stats = f"{g.in_degree(n)} xref(s), {g.out_degree(n)} call(s)"
        lines = [(f"{n:08X}", "", stats, "imported" if external else "")]
        return _NodeItem(n, _short(name), lines, kind, self,
                         nav_addr=n, full_name=name)

    def build(self, callgraph, image, root_addr: int | None = None) -> None:
        """Render the function-level call graph (IDA's 'Function calls')."""
        self.mode = self.MODE_CALL
        self._reset_scene()
        g = callgraph.graph
        if len(g) == 0:
            self._empty("No call graph: no functions recovered.")
            return

        nodes = [self._func_node(g, n) for n in g.nodes]
        edges = [(u, v, "tail" if data.get("tail") else "call")
                 for u, v, data in g.edges(data=True)]

        roots = [n for n in g.nodes if g.in_degree(n) == 0]
        if root_addr is not None and root_addr in g:
            roots = [root_addr] + [r for r in roots if r != root_addr]
        self._finish(nodes, edges, roots)
        if root_addr is not None:
            self.highlight(root_addr)

    def build_function_graph(self, callgraph, image, func_addr: int,
                             depth: int = 1) -> None:
        """Render one function's own call graph: callers above, callees below.

        This is what clicking a node in the whole-binary graph drills into,
        the same way IDA opens a function's xrefs chart. `depth` is the
        recursion depth followed in both directions.
        """
        self.mode = self.MODE_FUNC
        self._reset_scene()
        g = callgraph.graph
        if func_addr not in g:
            self._empty(f"{func_addr:#x}: not part of the call graph.")
            return

        keep = {func_addr}
        frontier = {func_addr}
        for _ in range(max(depth, 1)):                # callers, walking up
            nxt = {p for n in frontier for p in g.predecessors(n)} - keep
            keep |= nxt
            frontier = nxt
            if not frontier:
                break
        frontier = {func_addr}
        for _ in range(max(depth, 1)):                # callees, walking down
            nxt = {s for n in frontier for s in g.successors(n)} - keep
            keep |= nxt
            frontier = nxt
            if not frontier:
                break

        nodes = [self._func_node(g, n, center=(n == func_addr)) for n in keep]
        edges = [(u, v, "tail" if data.get("tail") else "call")
                 for u, v, data in g.edges(data=True) if u in keep and v in keep]

        roots = [n for n in keep if not (set(g.predecessors(n)) & keep)]
        self._finish(nodes, edges, roots or [func_addr])
        self.highlight(func_addr)

    # -- per-function basic-block flow chart ----------------------------
    def build_flowchart(self, image, func, insns: list, call_labels: dict | None = None) -> None:
        """Render the CFG of one function -- the IDA graph in the spec."""
        self.mode = self.MODE_FLOW
        self._reset_scene()
        if not insns:
            self._empty(f"{getattr(func, 'display_name', '?')}: no instructions.")
            return

        call_labels = call_labels or {}
        cfg = build_cfg(func.addr, insns)
        if not cfg.blocks:
            self._empty(f"{func.display_name}: no basic blocks recovered.")
            return

        block_addrs = set(cfg.blocks)
        nodes: list[_NodeItem] = []
        for blk in cfg.ordered_blocks():
            is_entry = blk.addr == cfg.entry
            title = func.display_name if is_entry else f"loc_{blk.addr:X}"
            lines = []
            nav = None
            for ins in blk.insns:
                ops, comment = ins.op_str, ""
                target = ins.branch_target()
                name = call_labels.get(ins.addr)
                if target is not None:
                    # symbolise branch operands the way IDA does: local jumps
                    # become loc_XXXX, resolved calls/tail-calls become names
                    if target in block_addrs and not ins.is_call:
                        ops = f"loc_{target:X}"
                    elif name:
                        ops = _short(name, 60)
                    if ins.is_call and nav is None:
                        nav = target
                lines.append((f"{ins.addr:08X}", ins.mnemonic, ops, comment))
            kind = "entry" if is_entry else "func"
            nodes.append(_NodeItem(blk.addr, title, lines, kind, self, nav_addr=nav))

        known = {n.key for n in nodes}
        edges: list[tuple] = []
        for blk in cfg.ordered_blocks():
            last = blk.last
            for i, s in enumerate(blk.succs):
                if s not in known:
                    continue
                if last.is_cond_jump:
                    kind = "true" if i == 0 else "false"
                else:
                    kind = "uncond"
                edges.append((blk.addr, s, kind))
            if blk.tail_call_target is not None:
                t = blk.tail_call_target
                if t not in known:
                    name = (image.plt_map.get(t)
                            or (image.function_at(t).display_name
                                if image.function_at(t) else f"sub_{t:x}"))
                    ext = _NodeItem(t, _short(name),
                                    [(f"{t:08X}", "", "tail call", "")],
                                    "extern", self, nav_addr=t, full_name=name)
                    nodes.append(ext)
                    known.add(t)
                edges.append((blk.addr, t, "tail"))

        self._finish(nodes, edges, [cfg.entry])
        self.highlight(cfg.entry)

    # ------------------------------------------------------- selection
    def select_node(self, key: int) -> None:
        for k, item in self._nodes.items():
            item.set_selected(k == key)

    def highlight(self, addr: int) -> None:
        """Select the node for `addr` (or, in flow-chart mode, the block containing it)."""
        target = addr
        if addr not in self._nodes and self.mode == self.MODE_FLOW:
            candidates = [k for k in self._nodes if k <= addr]
            target = max(candidates) if candidates else None
        if target is None or target not in self._nodes:
            return
        self.select_node(target)
        self.centerOn(self._nodes[target])
        self._sync_overview()
