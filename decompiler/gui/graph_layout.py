"""Sugiyama-style layered graph layout with orthogonal edge routing.

This is the geometry half of the IDA-like graph view: it knows nothing
about Qt, it just turns (node sizes, directed edges) into (positions,
polylines).  The pipeline is the classic four-phase one:

  1. cycle breaking   -- DFS back-edge detection (back edges are kept
                         and routed around the side, like IDA does),
  2. layer assignment -- longest path over the resulting DAG,
  3. ordering         -- dummy nodes for long edges + barycenter
                         sweeps to cut edge crossings,
  4. coordinates      -- per-layer packing plus a few
                         median/priority refinement passes, then
                         orthogonal routing through the dummy lanes.

Edges leave the bottom border of a node and enter the top border, with
the attachment points ("ports") spread across the border and sorted by
the direction the edge is heading, which is what gives IDA's graphs
their characteristic non-overlapping fan-out.
"""
from __future__ import annotations

import math
from collections import defaultdict

H_GAP = 28.0        # minimum horizontal gap between two boxes
V_GAP = 52.0        # vertical gap between layers (the edge channel)
BACK_LANE = 26.0    # horizontal spacing between back-edge return lanes
PORT_INSET = 0.18   # ports live inside the middle (1-2*inset) of a border


class Layout:
    """Lay out ``sizes`` / ``edges`` and expose positions + routes."""

    def __init__(self, sizes: dict, edges: list, roots: list | None = None):
        self.sizes = dict(sizes)
        self.roots = list(roots or [])

        seen: set[tuple] = set()
        self.edges: list[tuple] = []
        self.self_loops: list[tuple] = []
        for u, v, kind in edges:
            if u not in self.sizes or v not in self.sizes:
                continue
            if u == v:
                self.self_loops.append((u, v, kind))
                continue
            if (u, v) in seen:
                continue
            seen.add((u, v))
            self.edges.append((u, v, kind))

        self.pos: dict = {}                # key -> (x, y) of top-left corner
        self.routes: list[tuple] = []      # (points, kind, is_back)
        self.layer: dict = {}

    # ------------------------------------------------------------------
    def run(self) -> tuple[dict, list]:
        """Lay out every weakly-connected component, then pack them."""
        if not self.sizes:
            return {}, []
        comps = self._components()
        if len(comps) <= 1:
            return self._run_component()

        all_edges = self.edges + self.self_loops
        blocks = []
        for comp in comps:
            sub = Layout({n: self.sizes[n] for n in comp},
                         [e for e in all_edges if e[0] in comp],
                         [r for r in self.roots if r in comp])
            pos, routes = sub.run()
            blocks.append((pos, routes, sub.sizes, self._bbox(pos, routes, sub.sizes)))
        self._pack(blocks, comps)
        return self.pos, self.routes

    def _components(self) -> list[set]:
        """Weakly-connected components, largest/most-rooted first."""
        adj = defaultdict(set)
        for u, v, _k in self.edges:
            adj[u].add(v)
            adj[v].add(u)
        seen: set = set()
        comps: list[set] = []
        for n in self.sizes:
            if n in seen:
                continue
            comp, stack = set(), [n]
            seen.add(n)
            while stack:
                cur = stack.pop()
                comp.add(cur)
                for m in adj[cur]:
                    if m not in seen:
                        seen.add(m)
                        stack.append(m)
            comps.append(comp)
        primary = self.roots[0] if self.roots else None
        comps.sort(key=lambda c: (primary not in c, -len(c)))
        return comps

    @staticmethod
    def _bbox(pos, routes, sizes) -> tuple[float, float, float, float]:
        xs, ys, xe, ye = [], [], [], []
        for n, (x, y) in pos.items():
            w, h = sizes.get(n, (0.0, 0.0))
            xs.append(x); ys.append(y); xe.append(x + w); ye.append(y + h)
        for points, _k, _b in routes:
            for x, y in points:
                xs.append(x); ys.append(y); xe.append(x); ye.append(y)
        if not xs:
            return 0.0, 0.0, 0.0, 0.0
        return min(xs), min(ys), max(xe), max(ye)

    def _pack(self, blocks, comps) -> None:
        """Shelf-pack the laid-out components into a roughly square area."""
        widths = [b[3][2] - b[3][0] for b in blocks]
        heights = [b[3][3] - b[3][1] for b in blocks]
        area = sum(w * h for w, h in zip(widths, heights))
        target = max(max(widths), math.sqrt(max(area, 1.0) * 2.5))
        gap = 90.0
        cx, cy, row_h = 0.0, 0.0, 0.0
        for (pos, routes, _sizes, bbox), w, h in zip(blocks, widths, heights):
            if cx > 0 and cx + w > target:
                cx, cy = 0.0, cy + row_h + gap
                row_h = 0.0
            dx, dy = cx - bbox[0], cy - bbox[1]
            for n, (x, y) in pos.items():
                self.pos[n] = (x + dx, y + dy)
            for points, kind, is_back in routes:
                self.routes.append(([(x + dx, y + dy) for x, y in points], kind, is_back))
            cx += w + gap
            row_h = max(row_h, h)

    # ------------------------------------------------------------------
    def _run_component(self) -> tuple[dict, list]:
        self._succ = defaultdict(list)
        self._pred = defaultdict(list)
        for u, v, _k in self.edges:
            self._succ[u].append(v)
            self._pred[v].append(u)

        back = self._find_back_edges()
        self._assign_layers(back)
        order = self._order_layers(back)
        self._assign_coords(order)
        self._route(back)
        return self.pos, self.routes

    # -- phase 1 -------------------------------------------------------
    def _find_back_edges(self) -> set:
        """Iterative DFS; an edge into a node still on the stack is a back edge."""
        back: set = set()
        color: dict = {}                    # 0 = on stack, 1 = done
        start_order = list(self.roots) + [n for n in self.sizes if n not in self.roots]
        for start in start_order:
            if start in color:
                continue
            stack = [(start, iter(self._succ[start]))]
            color[start] = 0
            while stack:
                node, it = stack[-1]
                advanced = False
                for nxt in it:
                    state = color.get(nxt)
                    if state is None:
                        color[nxt] = 0
                        stack.append((nxt, iter(self._succ[nxt])))
                        advanced = True
                        break
                    if state == 0:
                        back.add((node, nxt))
                if not advanced:
                    color[node] = 1
                    stack.pop()
        return back

    # -- phase 2 -------------------------------------------------------
    def _assign_layers(self, back: set) -> None:
        indeg = {n: 0 for n in self.sizes}
        fwd = defaultdict(list)
        for u, v, _k in self.edges:
            if (u, v) in back:
                continue
            fwd[u].append(v)
            indeg[v] += 1

        layer = {n: 0 for n in self.sizes}
        ready = [n for n in self.sizes if indeg[n] == 0]
        # roots first so the entry function/block ends up top-left
        ready.sort(key=lambda n: (n not in self.roots, self._sort_key(n)))
        queue = list(ready)
        while queue:
            n = queue.pop(0)
            for m in fwd[n]:
                layer[m] = max(layer[m], layer[n] + 1)
                indeg[m] -= 1
                if indeg[m] == 0:
                    queue.append(m)
        # anything left is inside a cycle the DFS could not fully drain
        for n, d in indeg.items():
            if d > 0:
                preds = [p for p in self._pred[n] if (p, n) not in back]
                layer[n] = max((layer[p] + 1 for p in preds), default=layer[n])
        self.layer = layer

    @staticmethod
    def _sort_key(n):
        """Real nodes sort by address, dummies (tuples) sort after them."""
        return (0, n, "") if isinstance(n, int) else (1, 0, str(n))

    # -- phase 3 -------------------------------------------------------
    def _order_layers(self, back: set) -> list[list]:
        """Insert dummies for long edges, then run barycenter sweeps."""
        self.dummy_chain: dict[tuple, list] = {}
        self.dummy_layer: dict = {}
        nodes_by_layer: dict[int, list] = defaultdict(list)
        for n in self.sizes:
            nodes_by_layer[self.layer[n]].append(n)

        vsucc = defaultdict(list)
        vpred = defaultdict(list)
        counter = 0
        for u, v, _k in self.edges:
            if (u, v) in back:
                continue
            lu, lv = self.layer[u], self.layer[v]
            if lv - lu <= 1:
                vsucc[u].append(v)
                vpred[v].append(u)
                continue
            chain = []
            prev = u
            for lay in range(lu + 1, lv):
                d = ("__d", counter)
                counter += 1
                self.dummy_layer[d] = lay
                nodes_by_layer[lay].append(d)
                chain.append(d)
                vsucc[prev].append(d)
                vpred[d].append(prev)
                prev = d
            vsucc[prev].append(v)
            vpred[v].append(prev)
            self.dummy_chain[(u, v)] = chain

        self._vsucc, self._vpred = vsucc, vpred
        max_layer = max(nodes_by_layer) if nodes_by_layer else 0
        order = [sorted(nodes_by_layer.get(l, []), key=self._sort_key)
                 for l in range(max_layer + 1)]

        for sweep in range(8):
            downward = sweep % 2 == 0
            rng = range(1, len(order)) if downward else range(len(order) - 2, -1, -1)
            for li in rng:
                ref = order[li - 1] if downward else order[li + 1]
                index = {n: i for i, n in enumerate(ref)}
                cur = {n: i for i, n in enumerate(order[li])}
                nbrs = vpred if downward else vsucc

                def bary(n, _index=index, _nbrs=nbrs, _cur=cur):
                    vals = [_index[m] for m in _nbrs[n] if m in _index]
                    return sum(vals) / len(vals) if vals else _cur[n]

                order[li] = sorted(order[li], key=bary)
        return order

    # -- phase 4a: coordinates ----------------------------------------
    def _assign_coords(self, order: list[list]) -> None:
        def width(n):
            return self.sizes[n][0] if n in self.sizes else 10.0

        def height(n):
            return self.sizes[n][1] if n in self.sizes else 0.0

        # vertical: one band per layer, tall enough for its tallest box
        self.layer_y: list[float] = []
        self.layer_h: list[float] = []
        y = 0.0
        for row in order:
            h = max((height(n) for n in row), default=0.0)
            self.layer_y.append(y)
            self.layer_h.append(h)
            y += h + V_GAP

        # horizontal: pack, then pull each node toward its neighbours
        center: dict = {}
        for row in order:
            x = 0.0
            for n in row:
                center[n] = x + width(n) / 2
                x += width(n) + H_GAP
            shift = x / 2
            for n in row:
                center[n] -= shift

        for sweep in range(10):
            downward = sweep % 2 == 0
            rng = range(1, len(order)) if downward else range(len(order) - 2, -1, -1)
            for li in rng:
                row = order[li]
                nbrs = self._vpred if downward else self._vsucc
                desired = []
                for n in row:
                    vals = [center[m] for m in nbrs[n] if m in center]
                    desired.append(sum(vals) / len(vals) if vals else center[n])
                self._resolve_row(row, desired, center, width)

        min_c = min((center[n] - width(n) / 2 for row in order for n in row), default=0.0)
        for row in order:
            for n in row:
                cx = center[n] - min_c
                if n in self.sizes:
                    self.pos[n] = (cx - width(n) / 2, self.layer_y[self.layer[n]])
                else:
                    self.pos[n] = (cx, self.layer_y[self.dummy_layer[n]])
        self._center = {n: center[n] - min_c for row in order for n in row}
        self._order = order

    @staticmethod
    def _resolve_row(row, desired, center, width) -> None:
        """Place `row` as close to `desired` as the min-gap constraint allows."""
        n = len(row)
        if n == 0:
            return
        placed = list(desired)

        def gap(i, j):
            return width(row[i]) / 2 + H_GAP + width(row[j]) / 2

        # left to right: never overlap the previous box.  Afterwards the
        # row is strictly ordered, so every `hi` below is >= placed[i].
        for i in range(1, n):
            placed[i] = max(placed[i], placed[i - 1] + gap(i - 1, i))
        # right to left: take back whatever slack the first pass wasted
        for i in range(n - 2, -1, -1):
            hi = placed[i + 1] - gap(i, i + 1)
            lo = placed[i - 1] + gap(i - 1, i) if i > 0 else float("-inf")
            placed[i] = min(max(desired[i], lo), hi)
        # Both passes above can only push a crowded row to the *right*, which
        # would make every sweep drift the whole graph further right.  A
        # uniform shift keeps all the gaps but re-centres the row on what it
        # actually wanted, so a fan-out spreads symmetrically under its parent.
        drift = sum(d - p for d, p in zip(desired, placed)) / n
        for i in range(n):
            placed[i] += drift
        for i, node in enumerate(row):
            center[node] = placed[i]

    # -- phase 4b: orthogonal routing ----------------------------------
    def _ports(self, back: set):
        """Attachment point on each node border, spread out and sorted."""
        out_edges = defaultdict(list)
        in_edges = defaultdict(list)
        for u, v, kind in self.edges:
            is_back = (u, v) in back
            chain = self.dummy_chain.get((u, v))
            aim_out = self._center[chain[0]] if chain else self._center.get(v, 0.0)
            aim_in = self._center[chain[-1]] if chain else self._center.get(u, 0.0)
            out_edges[u].append(((u, v), aim_out, is_back))
            in_edges[v].append(((u, v), aim_in, is_back))

        port_out, port_in = {}, {}
        for node, lst in out_edges.items():
            lst.sort(key=lambda t: t[1])
            w = self.sizes[node][0]
            x0 = self.pos[node][0]
            for i, (key, _aim, _b) in enumerate(lst):
                frac = PORT_INSET + (1 - 2 * PORT_INSET) * ((i + 1) / (len(lst) + 1))
                port_out[key] = x0 + w * frac
        for node, lst in in_edges.items():
            lst.sort(key=lambda t: t[1])
            w = self.sizes[node][0]
            x0 = self.pos[node][0]
            for i, (key, _aim, _b) in enumerate(lst):
                frac = PORT_INSET + (1 - 2 * PORT_INSET) * ((i + 1) / (len(lst) + 1))
                port_in[key] = x0 + w * frac
        return port_out, port_in

    def _route(self, back: set) -> None:
        if not self.pos:
            return
        port_out, port_in = self._ports(back)
        right_edge = max(x + self.sizes[n][0] for n, (x, _y) in self.pos.items()
                         if n in self.sizes)
        lane_used = 0

        for u, v, kind in self.edges:
            key = (u, v)
            sx = port_out[key]
            sy = self.pos[u][1] + self.sizes[u][1]
            tx = port_in[key]
            ty = self.pos[v][1]

            if key in back:
                lane_used += 1
                lane = right_edge + BACK_LANE * lane_used
                pts = [(sx, sy), (sx, sy + V_GAP * 0.35),
                       (lane, sy + V_GAP * 0.35), (lane, ty - V_GAP * 0.4),
                       (tx, ty - V_GAP * 0.4), (tx, ty)]
                self.routes.append((pts, kind, True))
                continue

            pts = [(sx, sy)]
            cur_x, cur_y = sx, sy
            for d in self.dummy_chain.get(key, []):
                dx = self._center[d]
                lay = self.dummy_layer[d]
                band_top = self.layer_y[lay]
                band_bot = band_top + self.layer_h[lay]
                mid = (cur_y + band_top) / 2
                if abs(dx - cur_x) > 0.5:
                    pts += [(cur_x, mid), (dx, mid)]
                cur_x, cur_y = dx, max(band_bot, band_top)
                pts.append((dx, cur_y))
            if abs(tx - cur_x) > 0.5:
                mid = (cur_y + ty) / 2
                pts += [(cur_x, mid), (tx, mid)]
            pts.append((tx, ty))
            self.routes.append((pts, kind, False))

        for u, _v, kind in self.self_loops:
            x, y = self.pos[u]
            w, h = self.sizes[u]
            side = x + w + 18
            pts = [(x + w, y + h * 0.7), (side, y + h * 0.7),
                   (side, y - 14), (x + w * 0.75, y - 14), (x + w * 0.75, y)]
            self.routes.append((pts, kind, True))
