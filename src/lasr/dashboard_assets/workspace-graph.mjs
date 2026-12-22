/** Bounded, accessible visualization of recorded relationships. */
const NS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs = {}, text) {
  const n = document.createElementNS(NS, tag);
  for (const [key, val] of Object.entries(attrs))
    n.setAttribute(key, String(val));
  if (text != null) n.textContent = text;
  return n;
}
const GRAPH_PAD_X = 96;
const GRAPH_PAD_Y = 56;
const GRAPH_COL_GAP = 190;
const GRAPH_ROW_GAP = 76;
const GRAPH_TARGET_ASPECT = 1.85;

function graphColumns(groups, rows) {
  const columns = [];
  for (const group of groups) {
    if (!group.length) continue;
    for (let i = 0; i < group.length; i += rows)
      columns.push(group.slice(i, i + rows));
  }
  return columns;
}

export function graphPositions(nodes) {
  if (!nodes.length) return { positions: new Map(), width: 520, height: 260 };
  const groups = [[], [], []];
  for (const node of nodes)
    groups[node.type === "intent" ? 0 : node.type === "tool" ? 1 : 2].push(
      node,
    );
  const maxRows = Math.max(...groups.map((group) => group.length));
  let best = null;
  for (let rows = 1; rows <= maxRows; rows += 1) {
    const columns = graphColumns(groups, rows);
    const width = GRAPH_PAD_X * 2 + (columns.length - 1) * GRAPH_COL_GAP;
    const height = GRAPH_PAD_Y * 2 + (rows - 1) * GRAPH_ROW_GAP;
    const score = Math.max(width / GRAPH_TARGET_ASPECT, height);
    if (
      !best ||
      score < best.score - 1e-9 ||
      (Math.abs(score - best.score) < 1e-9 &&
        width * height < best.width * best.height)
    )
      best = { rows, columns, width, height, score };
  }
  const positions = new Map();
  best.columns.forEach((column, columnIndex) => {
    const offset = (best.rows - column.length) / 2;
    column.forEach((node, rowIndex) => {
      positions.set(node.id, {
        x: GRAPH_PAD_X + columnIndex * GRAPH_COL_GAP,
        y: GRAPH_PAD_Y + (rowIndex + offset) * GRAPH_ROW_GAP,
      });
    });
  });
  return { positions, width: best.width, height: best.height };
}
export function graphViewBox(width, height, zoom = 1, pan = { x: 0, y: 0 }) {
  const safeZoom = Math.min(
    1.8,
    Math.max(0.6, Number.isFinite(zoom) ? zoom : 1),
  );
  const viewWidth = width / safeZoom;
  const viewHeight = height / safeZoom;
  const clamp = (value, max) =>
    Math.min(
      Math.max(0, max),
      Math.max(0, Number.isFinite(value) ? value : 0),
    );
  return {
    x: clamp(pan?.x, width - viewWidth),
    y: clamp(pan?.y, height - viewHeight),
    width: viewWidth,
    height: viewHeight,
    zoom: safeZoom,
  };
}
export function graphSvg(
  graph,
  {
    mini = false,
    selected = "",
    zoom = 1,
    pan = { x: 0, y: 0 },
    onSelect = () => {},
    onPan = null,
  } = {},
) {
  const nodes = (graph?.nodes || []).slice(0, mini ? 12 : 80);
  const { positions, width, height } = graphPositions(nodes);
  const box = graphViewBox(width, height, zoom, pan);
  const svg = svgEl("svg", {
    viewBox: `${box.x} ${box.y} ${box.width} ${box.height}`,
    class: mini ? "graph-mini" : "graph-canvas",
    role: mini ? "img" : "group",
    "aria-label": "Exploration graph: recorded task and tool relationships",
  });
  svg.append(
    svgEl(
      "title",
      {},
      "Exploration graph — select a node to inspect its recorded relationships",
    ),
  );
  for (const edge of graph?.edges || []) {
    const a = positions.get(edge.source),
      b = positions.get(edge.target);
    if (!a || !b) continue;
    const sameColumn = a.x === b.x;
    const curve = sameColumn ? 75 : (b.x - a.x) / 2;
    svg.append(
      svgEl("path", {
        d: `M${a.x},${a.y} C${a.x + curve},${a.y} ${b.x + (sameColumn ? curve : -curve)},${b.y} ${b.x},${b.y}`,
        class: "graph-line",
      }),
    );
    if (!mini) {
      if (selected === edge.source || selected === edge.target)
        svg.append(
          svgEl(
            "text",
            {
              x: (a.x + b.x) / 2 + (sameColumn ? 42 : 0),
              y: (a.y + b.y) / 2 - 8,
              "text-anchor": "middle",
              class: "graph-edge-label",
            },
            edge.relation,
          ),
        );
    }
  }
  for (const n of nodes) {
    const p = positions.get(n.id);
    const group = svgEl("g", {
      class: `graph-node${selected === n.id ? " selected" : ""}`,
      ...(mini
        ? {}
        : {
            tabindex: "0",
            role: "button",
            "aria-label": `${n.type}: ${n.label}`,
            "aria-pressed": String(selected === n.id),
            "data-focus": `graph-${n.id}`,
          }),
    });
    const type = ["intent", "tool", "fact", "note"].includes(n.type)
      ? n.type
      : "other";
    group.append(
      svgEl(
        "title",
        {},
        `${n.label}\n${n.type}${n.status ? ` · ${n.status}` : ""}`,
      ),
    );
    group.append(
      svgEl("rect", {
        x: p.x - (mini ? 20 : 30),
        y: p.y - 19,
        width: mini ? 40 : 60,
        height: 38,
        rx: mini ? 8 : 11,
        class: `graph-node-shape ${type}`,
      }),
    );
    group.append(
      svgEl("circle", {
        cx: p.x,
        cy: p.y,
        r: 3,
        fill: n.type === "intent" ? "#b9dfcf" : "#b8cbdf",
      }),
    );
    if (!mini) {
      group.append(
        svgEl(
          "text",
          {
            x: p.x,
            y: p.y + 38,
            "text-anchor": "middle",
            class: "graph-label",
          },
          n.label.length > 18 ? `${n.label.slice(0, 17)}…` : n.label,
        ),
      );
      group.addEventListener("click", () => onSelect(n.id));
      group.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect(n.id);
        }
      });
    }
    svg.append(group);
  }
  if (!mini) {
    let drag = null;
    let dragged = false;
    const apply = (nextPan) => {
      const next = graphViewBox(width, height, box.zoom, nextPan);
      svg.setAttribute(
        "viewBox",
        `${next.x} ${next.y} ${next.width} ${next.height}`,
      );
      return { x: next.x, y: next.y };
    };
    svg.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      const rect = svg.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      drag = {
        id: event.pointerId,
        start: { x: event.clientX, y: event.clientY },
        scale: { x: box.width / rect.width, y: box.height / rect.height },
        pan: { x: box.x, y: box.y },
        last: { x: box.x, y: box.y },
        moved: false,
      };
      dragged = false;
    });
    svg.addEventListener("pointermove", (event) => {
      if (!drag || event.pointerId !== drag.id) return;
      const dx = (event.clientX - drag.start.x) * drag.scale.x;
      const dy = (event.clientY - drag.start.y) * drag.scale.y;
      const distance =
        Math.abs(event.clientX - drag.start.x) +
        Math.abs(event.clientY - drag.start.y);
      if (!drag.moved && distance > 3) {
        drag.moved = true;
        dragged = true;
        // Capture only once dragging starts so plain clicks still reach nodes.
        svg.setPointerCapture?.(event.pointerId);
      }
      if (!drag.moved) return;
      drag.last = apply({
        x: drag.pan.x - dx,
        y: drag.pan.y - dy,
      });
    });
    const end = (event) => {
      if (!drag || event.pointerId !== drag.id) return;
      const done = drag;
      drag = null;
      if (svg.hasPointerCapture?.(event.pointerId))
        svg.releasePointerCapture(event.pointerId);
      if (done.moved && onPan) onPan(done.last);
      else if (!done.moved) dragged = false;
    };
    svg.addEventListener("pointerup", end);
    svg.addEventListener("pointercancel", end);
    svg.addEventListener(
      "click",
      (event) => {
        if (!dragged) return;
        dragged = false;
        event.stopPropagation();
        event.preventDefault();
      },
      true,
    );
  }
  return svg;
}
