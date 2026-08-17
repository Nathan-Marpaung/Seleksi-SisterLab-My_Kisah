from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QSplitter, QListWidget,
    QListWidgetItem, QLineEdit, QTabWidget, QFileDialog, QMessageBox, QLabel,
    QToolBar, QStatusBar, QComboBox, QCheckBox, QPushButton, QSpinBox,
    QSizePolicy,
)

from ..core.elf_loader import ElfLoader, ElfImage, FunctionInfo
from ..core.disassembler import Disassembler
from ..core.decompiler import Decompiler, DecompiledFunction
from ..core.callgraph import CallGraph
from ..core.patcher import Patcher

from .code_view import CodeView
from .disasm_view import DisasmView
from .callgraph_view import CallGraphView
from .patch_dialog import PatchDialog


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Zeta Decompiler")
        self.resize(1400, 860)

        self.image: ElfImage | None = None
        self.disasm: Disassembler | None = None
        self.decompiler: Decompiler | None = None
        self.callgraph: CallGraph | None = None
        self.patcher: Patcher | None = None
        self.path: str | None = None
        self._decompiled_cache: dict[int, DecompiledFunction] = {}
        self._current_func: FunctionInfo | None = None
        self._current_insns: list = []
        self._current_call_labels: dict[int, str] = {}
        self._graph_state: tuple | None = None   # ("call", None) | ("flow", func_addr)

        self._build_ui()
        self._build_menu()

    # ---------------------------------------------------------------
    def _build_ui(self) -> None:
        splitter = QSplitter(Qt.Horizontal)

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(4, 4, 4, 4)
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Quick search function name...")
        self.search_box.textChanged.connect(self._filter_functions)
        left_layout.addWidget(self.search_box)
        self.func_list = QListWidget()
        self.func_list.currentItemChanged.connect(self._on_function_selected)
        left_layout.addWidget(self.func_list)
        splitter.addWidget(left)

        self.tabs = QTabWidget()
        self.code_view = CodeView()
        self.code_view.call_activated.connect(self._goto_addr)
        self.code_view.line_selected.connect(self._on_code_line_selected)
        self.tabs.addTab(self.code_view, "Pseudo-C++")

        self.disasm_view = DisasmView()
        self.disasm_view.call_activated.connect(self._goto_addr)
        self.disasm_view.patch_requested.connect(self._open_patch_dialog)
        self.tabs.addTab(self.disasm_view, "Disassembly")

        graph_container = QWidget()
        gv_layout = QVBoxLayout(graph_container)
        gv_layout.setContentsMargins(0, 0, 0, 0)
        toolbar = QHBoxLayout()
        self.graph_mode = QComboBox()
        self.graph_mode.addItems([
            "Call graph (whole binary)",
            "Call graph (current function)",
            "Flow chart (current function)",
        ])
        self.graph_mode.currentIndexChanged.connect(lambda _i: self._refresh_graph())
        toolbar.addWidget(self.graph_mode)
        self.back_btn = QPushButton("< Whole binary")
        self.back_btn.setToolTip("Back to the whole-binary call graph (Esc)")
        self.back_btn.setEnabled(False)
        self.back_btn.clicked.connect(self._graph_back)
        toolbar.addWidget(self.back_btn)
        toolbar.addWidget(QLabel("Depth:"))
        self.graph_depth = QSpinBox()
        self.graph_depth.setRange(1, 6)
        self.graph_depth.setValue(1)
        self.graph_depth.setToolTip("How many call levels around the function to show")
        self.graph_depth.setEnabled(False)
        self.graph_depth.valueChanged.connect(lambda _v: self._refresh_graph(force=True))
        toolbar.addWidget(self.graph_depth)
        zin = QPushButton("+"); zin.setToolTip("Zoom in"); zin.clicked.connect(lambda: self.callgraph_view.zoom_in())
        zout = QPushButton("-"); zout.setToolTip("Zoom out"); zout.clicked.connect(lambda: self.callgraph_view.zoom_out())
        zfit = QPushButton("Fit"); zfit.clicked.connect(lambda: self.callgraph_view.zoom_fit())
        zreset = QPushButton("1:1"); zreset.setToolTip("Reset zoom"); zreset.clicked.connect(lambda: self.callgraph_view.zoom_reset())
        refresh = QPushButton("Rebuild"); refresh.clicked.connect(self._rebuild_callgraph_view)
        for b in (zin, zout, zfit, zreset, refresh):
            b.setMaximumWidth(70)
            toolbar.addWidget(b)
        self.overview_box = QCheckBox("Overview")
        self.overview_box.setChecked(True)
        self.overview_box.toggled.connect(lambda on: self.callgraph_view.set_overview_visible(on))
        toolbar.addWidget(self.overview_box)
        toolbar.addStretch(1)
        gv_layout.addLayout(toolbar)

        # Second row so the legend never competes with the controls for
        # width; a wide toolbar would otherwise squeeze the function list.
        legend = QLabel(
            '<span style="color:#008000">&#9644;</span> taken &nbsp;'
            '<span style="color:#b00000">&#9644;</span> not taken &nbsp;'
            '<span style="color:#0000c0">&#9644;</span> jmp / call &nbsp;'
            '<span style="color:#b06000">&#9644;</span> tail call &nbsp;&nbsp;|&nbsp;&nbsp;'
            'click a node = its own call graph, double click = its flow chart, Esc = back'
        )
        legend.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        legend.setMinimumWidth(0)
        legend.setStyleSheet("color: #555555; font-size: 11px; padding: 0 4px 2px 4px;")
        gv_layout.addWidget(legend)
        self.callgraph_view = CallGraphView()
        self.callgraph_view.node_clicked.connect(self._on_graph_node_clicked)
        self.callgraph_view.node_activated.connect(self._on_graph_node_activated)
        self.callgraph_view.back_requested.connect(self._graph_back)
        gv_layout.addWidget(self.callgraph_view)
        self.graph_tab_index = self.tabs.addTab(graph_container, "Call Graph")
        self.tabs.currentChanged.connect(lambda _i: self._refresh_graph())

        splitter.addWidget(self.tabs)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([320, 1080])
        self.setCentralWidget(splitter)

        self.setStatusBar(QStatusBar())

    def _build_menu(self) -> None:
        menu = self.menuBar().addMenu("&File")
        open_action = QAction("&Open Binary...", self)
        open_action.setShortcut(QKeySequence.Open)
        open_action.triggered.connect(self._open_file_dialog)
        menu.addAction(open_action)
        quit_action = QAction("E&xit", self)
        quit_action.triggered.connect(self.close)
        menu.addAction(quit_action)

    # ---------------------------------------------------------------
    def _open_file_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open ELF binary")
        if path:
            self.load_binary(path)

    def load_binary(self, path: str) -> None:
        try:
            image = ElfLoader().load(path)
        except Exception as e:
            QMessageBox.critical(self, "Failed to load binary", str(e))
            return
        self.image = image
        self.path = path
        self.disasm = Disassembler(image)
        self.decompiler = Decompiler(image)
        self.patcher = Patcher(image, path)
        self._decompiled_cache = {}
        self.callgraph = None
        self._graph_state = None

        self.func_list.clear()
        for f in image.functions:
            label = f"{f.addr:#010x}  {f.display_name}"
            if f.is_library:
                label += "   [lib]"
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, f.addr)
            self.func_list.addItem(item)

        pie_txt = "PIE" if image.is_pie else "non-PIE"
        self.statusBar().showMessage(
            f"{path}   entry={image.entry:#x}   {pie_txt}   {len(image.functions)} functions"
        )
        self.setWindowTitle(f"Zeta Decompiler - {path}")

        main_f = image.function_by_name("main")
        if main_f is not None:
            self._select_function(main_f.addr)
        elif image.functions:
            self._select_function(image.functions[0].addr)

    # ---------------------------------------------------------------
    def _filter_functions(self, text: str) -> None:
        text = text.lower()
        for i in range(self.func_list.count()):
            item = self.func_list.item(i)
            item.setHidden(text not in item.text().lower())

    def _on_function_selected(self, current: QListWidgetItem, _prev) -> None:
        if current is None:
            return
        addr = current.data(Qt.UserRole)
        self._show_function(addr)

    def _select_function(self, addr: int) -> None:
        for i in range(self.func_list.count()):
            item = self.func_list.item(i)
            if item.data(Qt.UserRole) == addr:
                item.setHidden(False)
                self.func_list.setCurrentItem(item)
                return
        self._show_function(addr)

    def _goto_addr(self, addr: int) -> None:
        f = self.image.function_at(addr) if self.image else None
        if f is not None:
            self._select_function(f.addr)
        else:
            # graph nodes for PLT/imported symbols land here on every click,
            # so this stays a status-bar note rather than a modal dialog
            name = self.image.plt_map.get(addr) if self.image else None
            self.statusBar().showMessage(
                f"{name or f'{addr:#x}'}: no reconstructable body "
                f"(external/library symbol)", 4000)

    def _show_function(self, addr: int) -> None:
        f = self.image.function_at(addr)
        if f is None:
            return
        self._current_func = f

        if addr not in self._decompiled_cache:
            try:
                self._decompiled_cache[addr] = self.decompiler.decompile(f)
            except Exception as e:
                self.code_view.setPlainText(f"/* decompilation failed: {e} */")
                self._decompiled_cache.pop(addr, None)
        df = self._decompiled_cache.get(addr)
        if df is not None:
            text = df.render()
            line_targets = {}
            line_addrs = {}
            for i, ln in enumerate(df.lines):
                if ln.addr is not None:
                    line_addrs[i] = ln.addr
                if ln.call_target is not None:
                    line_targets[i] = ln.call_target
            self.code_view.set_content(text, line_targets, line_addrs)

        insns = self.disasm.disasm_function(f)
        call_labels = {}
        for ins in insns:
            if ins.is_call or ins.is_jump:
                t = ins.branch_target()
                if t is not None:
                    fn = self.image.function_at(t)
                    if fn is not None:
                        call_labels[ins.addr] = fn.display_name
                    elif t in self.image.plt_map:
                        call_labels[ins.addr] = self.image.plt_map[t]
        self.disasm_view.set_instructions(insns, call_labels)

        self._current_insns = insns
        self._current_call_labels = call_labels
        self._refresh_graph()

    def _on_code_line_selected(self, addr: int) -> None:
        if addr >= 0:
            self.disasm_view.select_addr(addr)

    MODE_WHOLE, MODE_FUNC, MODE_FLOW = 0, 1, 2

    def _refresh_graph(self, force: bool = False) -> None:
        """Build (or just re-highlight) the graph tab for the current state.

        The graph is only laid out while its tab is actually visible, and
        only when the mode/function it shows has changed -- selecting a
        function with the whole-binary call graph already on screen just
        moves the highlight instead of re-running the layout.
        """
        if self.image is None or self.tabs.currentIndex() != self.graph_tab_index:
            return
        mode = self.graph_mode.currentIndex()
        self.back_btn.setEnabled(mode != self.MODE_WHOLE)
        self.graph_depth.setEnabled(mode == self.MODE_FUNC)
        cur = self._current_func.addr if self._current_func else None

        if mode == self.MODE_WHOLE:
            if self.callgraph is None:
                self.callgraph = CallGraph(self.image)
            if force or self._graph_state != ("call", None):
                self.callgraph_view.build(self.callgraph, self.image, root_addr=cur)
                self._graph_state = ("call", None)
            elif cur is not None:
                self.callgraph_view.highlight(cur)
            return

        if cur is None:
            return
        if mode == self.MODE_FUNC:
            if self.callgraph is None:
                self.callgraph = CallGraph(self.image)
            depth = self.graph_depth.value()
            if force or self._graph_state != ("func", cur, depth):
                self.callgraph_view.build_function_graph(
                    self.callgraph, self.image, cur, depth=depth)
                self._graph_state = ("func", cur, depth)
        else:
            if force or self._graph_state != ("flow", cur):
                self.callgraph_view.build_flowchart(
                    self.image, self._current_func,
                    self._current_insns, self._current_call_labels)
                self._graph_state = ("flow", cur)

    def _set_graph_mode(self, mode: int) -> None:
        """Switch mode, making sure the graph is rebuilt either way (a combo
        that is already on `mode` emits no signal of its own)."""
        if self.graph_mode.currentIndex() == mode:
            self._refresh_graph()
        else:
            self.graph_mode.setCurrentIndex(mode)

    def _on_graph_node_clicked(self, addr: int) -> None:
        """Single click in a call graph: open that function's own graph."""
        f = self.image.function_at(addr) if self.image else None
        if f is None:
            self._goto_addr(addr)          # external/PLT symbol: just report it
            return
        self._select_function(f.addr)
        self._set_graph_mode(self.MODE_FUNC)

    def _on_graph_node_activated(self, addr: int) -> None:
        """Double click on a node: open that function's flow chart."""
        f = self.image.function_at(addr) if self.image else None
        if f is None:
            self._goto_addr(addr)
            return
        self._select_function(f.addr)
        self._set_graph_mode(self.MODE_FLOW)

    def _graph_back(self) -> None:
        """Esc / the Back button: leave a drilled-into function graph."""
        if self.graph_mode.currentIndex() != self.MODE_WHOLE:
            self.graph_mode.setCurrentIndex(self.MODE_WHOLE)

    def _rebuild_callgraph_view(self) -> None:
        if self.image is None:
            return
        self.callgraph = CallGraph(self.image)
        self._refresh_graph(force=True)

    # ---------------------------------------------------------------
    def _open_patch_dialog(self, addr: int, size: int, text: str) -> None:
        if self.patcher is None:
            return
        dlg = PatchDialog(self.patcher, addr, size, text, self)
        if dlg.exec():
            self._decompiled_cache.clear()
            self.callgraph = None
            self._graph_state = None
            cur = self._current_func.addr if self._current_func else addr
            self._show_function(cur)
            self.statusBar().showMessage(f"Patched instruction at {addr:#x} -- written live to {self.path}", 5000)
