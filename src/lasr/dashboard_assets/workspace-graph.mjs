/** Bounded, accessible visualization of recorded relationships. */
const NS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs = {}, text) {
  const n = document.createElementNS(NS, tag);
  for (const [key, val] of Object.entries(attrs))
    n.setAttribute(key, String(val));
  if (text != null) n.textContent = text;
  return n;
}
export function graphPositions(nodes) {
  const columns = [[], [], []];
  for (const node of nodes)
    columns[node.type === "intent" ? 0 : node.type === "tool" ? 1 : 2].push(
      node,
    );
  const height = Math.max(260, ...columns.map((c) => c.length * 82 + 60));
  const positions = new Map();
  columns.forEach((col, i) =>
    col.forEach((node, j) =>
      positions.set(node.id, {
        x: 80 + i * 180,
        y: 50 + (j + 0.5) * ((height - 100) / col.length),
      }),
    ),
  );
  return { positions, width: 520, height };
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
    if (!mini)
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
          n.label.length > 23 ? `${n.label.slice(0, 21)}…` : n.label,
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
      svg.setPointerCapture?.(event.pointerId);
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
