// CI only. Read geometry from same-origin srcdoc frames, never add scripts to
// a generated report. Browser input must be the synthetic files from CI.
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const dir = process.argv[2];
const frames = [];
for (const name of ["summary", "empty", "review"]) {
  const html = fs.readFileSync(path.join(dir, name + ".html"), "utf8");
  if (/<script|<form|(?:href|src)\s*=|https?:|private-note|SYNTHETIC_ONLY|NaN|Infinity/i.test(html)) {
    throw Error("unexpected external resource, invalid metric or private data");
  }
  if (name === "empty" && !html.includes("—")) throw Error("undefined metrics need a placeholder");
  for (const width of [360, 1440]) {
    const attr = html.replaceAll("&", "&amp;").replaceAll('"', "&quot;");
    frames.push('<iframe title="' + name + width + '" width="' + width +
      '" height="3000" srcdoc="' + attr + '"></iframe>');
  }
}
const file = path.join(dir, "layout.html");
fs.writeFileSync(file, '<!doctype html><meta charset="utf-8">' + frames.join("") +
  '<script>window.onload = () => {' +
  ' const issues = [];' +
  ' for (const frame of document.querySelectorAll("iframe")) {' +
  '   const doc = frame.contentDocument;' +
  '   if (!doc.querySelector("main") || doc.documentElement.scrollWidth > frame.clientWidth ||' +
  '       Array.from(doc.querySelectorAll("dd,dt,pre")).some(e => e.scrollWidth > e.clientWidth+1))' +
  '     issues.push(frame.title);' +
  ' }' +
  ' document.body.textContent = issues.length ? issues.join(",") : "layout-ok";' +
  '}</script>');
const dom = execFileSync("google-chrome", [
  "--headless", "--disable-background-networking", "--disable-gpu",
  "--user-data-dir=" + path.join(dir, "chrome"), "--dump-dom", pathToFileURL(file).href
], {encoding:"utf8", timeout:30000, maxBuffer:1024*1024});
if (!dom.includes("<body>layout-ok</body>")) throw Error("layout check failed: " + dom.slice(-200));
console.log("Layout OK: summary, empty and report at 360px and 1440px");
