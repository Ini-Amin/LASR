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
export function graphSvg(
  graph,
  { mini = false, selected = "", zoom = 1, onSelect = () => {} } = {},
) {
  const nodes = (graph?.nodes || []).slice(0, mini ? 12 : 80);
  const { positions, width, height } = graphPositions(nodes);
  const svg = svgEl("svg", {
    viewBox: `0 0 ${width / zoom} ${height / zoom}`,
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
  return svg;
}
