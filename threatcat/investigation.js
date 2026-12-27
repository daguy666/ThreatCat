// Investigation page: run several lookups, then show how the indicators relate.
// Everything from a source is shown defanged and only ever as text.
const MAX = 10;
// colours checked for colour-blind separation on this background
const KINDS = { ip: ["IP address", "#338ced"], domain: ["Domain", "#00a888"], malware: ["Malware", "#e76624"],
  actor: ["Threat actor", "#e24d8b"], report: ["OTX report", "#9887ef"], network: ["Network (weak link)", "#d28e05"],
  other: ["Other indicator", "#8b9894"] };
const RINGS = { red: "#eb6263", yellow: "#fbb315", green: "#54c424", grey: "#6b7773" };
let results = [], skipWait = false, replay = false;

const $ = id => document.getElementById(id);
function el(tag, attrs, ...kids) {
  const node = document.createElement(tag);
  Object.assign(node, attrs || {});
  node.append(...kids.flat(Infinity).filter(k => k !== null && k !== undefined && k !== ""));
  return node;
}
function svg(tag, attrs, ...kids) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  node.append(...kids);
  return node;
}
const pause = ms => new Promise(done => setTimeout(done, ms));
const refang = s => s.replace(/\[:\/\/\]/g, "://").replace(/\[\.\]|\(\.\)/g, ".").replace(/\[@\]/g, "@").replace(/\[:\]/g, ":")
  .replace(/^hxxp/i, "http").replace(/^fxp/i, "ftp");
const defang = s => String(s).replace(/^http/i, "hxxp").replace("://", "[://]").replace(/\./g, "[.]").replace(/@/g, "[@]");
const clip = (s, n = 34) => s.length > n ? s.slice(0, n - 1) + "…" : s;

// One per line, or CSV (commas or tabs). Quote a value that itself contains a comma; a header row is ignored.
const HEADERS = new Set(["indicator", "indicators", "ioc", "iocs", "value", "type"]);
function parse(text) {
  const fields = [...text.matchAll(/"((?:[^"\n]|"")*)"|[^,\t\r\n]+/g)].map(m => (m[1] ?? m[0]).replace(/""/g, '"').trim());
  return [...new Set(fields.filter(f => f && !HEADERS.has(f.toLowerCase())).map(refang))];
}

// An OTX pulse link (or its 24-character ID) stands for the indicators inside it
const PULSE = /^(?:(?:https?:\/\/)?otx\.alienvault\.com\/pulse\/)?([0-9a-f]{24})\/?(?:[?#].*)?$/i;

const VERBS = ["sniffing out", "stalking", "pawing at", "pouncing on", "tracking"];

function logLine(...kids) {
  const line = el("div", null, ...kids);
  $("log").append(line);
  $("log").scrollTop = $("log").scrollHeight;
  return line;
}
const busy = text => [el("b", null, "[>] "), el("span", { className: "now" }, text), el("span", { className: "cursor" })];

// move the cat along its track, and fill the bar under it, as far as the lookups have got
function hunting(done, total) {
  const share = total ? done / total : 0, filled = Math.round(share * 24);
  $("cat").style.left = `calc((100% - 144px) * ${share})`;
  $("meter").textContent = `[${"#".repeat(filled)}${"·".repeat(24 - filled)}] ${Math.round(share * 100)}%  ${done}/${total || "?"}`;
}

async function expand(queries) {
  const list = new Map(), notes = [], seen = new Set(); // query -> the pulses it came from
  const add = (query, pulse) => {
    if (!list.has(query)) list.set(query, []);
    if (pulse) list.get(query).push(pulse);
  };
  for (const query of queries) {
    const id = PULSE.exec(query)?.[1].toLowerCase();
    if (!id) { add(query); continue; }
    if (seen.has(id)) continue;
    seen.add(id);
    if (list.size >= MAX) { // full, so there is no reason to read more pulses
      notes.push(`Pulse ${id} was not read: already at ${MAX} indicators.`);
      continue;
    }
    $("status").textContent = "Reading the OTX pulse…";
    const reading = logLine(...busy("fetching the OTX pulse…"));
    try {
      const res = await fetch("/api/pulse?id=" + id, { headers: { "X-Threatcat": "1" } });
      const pulse = await res.json();
      if (!res.ok) throw new Error(pulse.error);
      pulse.indicators.forEach(i => add(refang(i), { id, name: pulse.name }));
      notes.push(`Pulse “${pulse.name}”: ` + (pulse.total > pulse.indicators.length
        ? `${pulse.indicators.length} of its ${pulse.total} indicators taken.` : `${pulse.total} indicators.`) + (pulse.inactive ? ` OTX marks ${pulse.inactive} of them inactive.` : ""));
    } catch (error) {
      notes.push("Could not read the pulse: " + error.message);
    }
    reading.querySelector(".cursor").remove();
  }
  return { list: [...list], notes };
}

async function ask(query, asTyped) {
  const res = await fetch(`/api/lookup?q=${encodeURIComponent(query)}${asTyped ? "&as_typed=1" : ""}${replay ? "&replay=1" : ""}`, { headers: { "X-Threatcat": "1" } });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}

// VirusTotal allows 4 a minute, so a longer list waits for it (other answers are cached meanwhile)
async function lookUp(query, position) {
  for (;;) {
    let d = await ask(query);
    if (d.kind === "spelling") throw new Error("not a recognised name" + (d.suggestions?.length ? `; did you mean ${d.suggestions[0]}?` : ""));
    const limited = d.cards.find(c => c.title === "VirusTotal" && !c.ok && /a minute; try again in (\d+)/.test(c.error));
    if (!limited || skipWait) return d;
    let seconds = +/in (\d+) seconds/.exec(limited.error)[1] + 1;
    $("skip").hidden = false;
    while (seconds-- > 0 && !skipWait) {
      $("status").textContent = `${position}: waiting ${seconds}s for VirusTotal's 4-a-minute limit…`;
      $("hunt").classList.add("napping");
      $("nap").textContent = `zZz cat nap: ${seconds}s until VirusTotal lets us back in (4 a minute)`;
      await pause(1000);
    }
    $("hunt").classList.remove("napping");
    $("nap").textContent = "";
    $("skip").hidden = true;
  }
}

// keep only what this page shows, and name the things an indicator can share with another
function digest(d) {
  const things = new Map(); // key -> {kind, name, why}
  const add = (kind, value, why) => {
    const name = String(value || "").trim();
    if (name) things.set(kind + ":" + name.toLowerCase(), { kind, name: kind === "report" || kind === "actor" || kind === "malware" || kind === "network" ? name : defang(name), why });
  };
  const good = d.cards.some(c => c.flag?.level === "good"); // known-good things collect junk reports
  const value = d.value.toLowerCase();
  let host = "";
  if (d.kind === "url" || d.kind === "domain") host = d.host;
  if (d.kind === "email") host = value.split("@")[1];
  if (host && !/^[\d.]+$/.test(host) && !host.includes(":")) add("domain", host, d.kind === "domain" ? "is" : "uses the domain");
  for (const ip of d.ips || []) add("ip", ip, d.kind === "ip" ? "is" : "resolves to");
  const facts = {};
  for (const c of d.cards) {
    if (!c.ok) continue;
    for (const [k, v] of c.facts) if (v && !facts[k]) facts[k] = v;
    for (const [k, v] of c.facts) if (k === "Network" || k === "Organisation") add("network", v, "is on");
    if (!good && c.title.startsWith("AlienVault OTX"))
      for (const i of c.items.slice(0, 10)) if (i.url) things.set("report:" + i.url, { kind: "report", name: i.text, why: "is named in" });
  }
  for (const a of d.related?.actors || []) add("actor", a.name, "is tied to the actor");
  for (const m of d.related?.malware || []) add("malware", m.name, "is tied to the malware");
  if (d.kind === "actor") add("actor", d.value, "is");
  return {
    kind: d.kind, safe: d.safe, value, host: (host || "").toLowerCase(), ips: d.ips || [],
    light: d.tldr.badge ? "grey" : d.tldr.light, badge: d.tldr.badge || d.tldr.light.toUpperCase(),
    headline: d.tldr.headline || d.verdict.title,
    flagged: d.tldr.rows.filter(r => r.light === "red").map(r => r.source),
    actions: d.actions || null,
    country: facts.Country || "", network: facts.Network || facts.Organisation || "",
    things: [...things].map(([key, t]) => ({ key, ...t })),
  };
}

// indicators are points; so is anything they can share
function network() {
  const nodes = new Map(), edges = [];
  const good = results.filter(r => !r.error);
  good.forEach((r, i) => nodes.set("in:" + i, { id: "in:" + i, indicator: r, kind: r.kind, name: r.safe }));
  const self = r => r.kind === "ip" ? "ip:" + r.ips[0] : r.kind === "domain" ? "domain:" + r.value
    : r.kind === "actor" ? "actor:" + r.value : null;
  const own = new Map(good.map((r, i) => [self(r), "in:" + i]).filter(([k]) => k));
  good.forEach((r, i) => {
    for (const t of r.things) {
      const target = own.get(t.key);
      if (target === "in:" + i) continue; // itself
      if (target) { edges.push({ a: "in:" + i, b: target, why: t.why === "is" ? "matches" : t.why }); continue; }
      if (!nodes.has(t.key)) nodes.set(t.key, { id: t.key, kind: t.kind, name: t.name, users: 0 });
      nodes.get(t.key).users++;
      edges.push({ a: "in:" + i, b: t.key, why: t.why });
    }
    // one listed domain under another
    good.forEach((other, j) => {
      if (i !== j && other.kind === "domain" && r.host && r.host !== other.value && r.host.endsWith("." + other.value))
        edges.push({ a: "in:" + i, b: "in:" + j, why: "is a subdomain of" });
    });
  });
  return { nodes, edges };
}

function visible() {
  const { nodes, edges } = network();
  const all = $("everything").checked;
  const extra = {};
  const keep = new Set([...nodes.values()].filter(n => {
    if (n.indicator || n.users > 1) return true;
    if (!all) return false;
    const owner = edges.find(e => e.b === n.id).a;
    return (extra[owner] = (extra[owner] || 0) + 1) <= 8; // a few each, or the graph becomes a hairball
  }).map(n => n.id));
  return { nodes: [...nodes.values()].filter(n => keep.has(n.id)), edges: edges.filter(e => keep.has(e.a) && keep.has(e.b)) };
}

// a small force layout: points push apart, lines pull together
function layout(nodes, edges, W, H) {
  nodes.forEach((n, i) => {
    const angle = 2 * Math.PI * i / nodes.length;
    n.x = W / 2 + Math.cos(angle) * W / 3; n.y = H / 2 + Math.sin(angle) * H / 3;
  });
  const at = new Map(nodes.map(n => [n.id, n]));
  const ideal = Math.max(70, Math.min(170, Math.sqrt(W * H / Math.max(1, nodes.length))));
  for (let step = 0; step < 300; step++) {
    const heat = 12 * (1 - step / 300) + .5;
    nodes.forEach(n => { n.dx = (W / 2 - n.x) * .15; n.dy = (H / 2 - n.y) * .2; });
    for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i], b = nodes[j], x = a.x - b.x || .1, y = a.y - b.y || .1, d2 = x * x + y * y;
      const push = ideal * ideal / d2 * .25;
      a.dx += x * push; a.dy += y * push; b.dx -= x * push; b.dy -= y * push;
    }
    for (const e of edges) {
      const a = at.get(e.a), b = at.get(e.b), x = a.x - b.x, y = a.y - b.y, pull = Math.hypot(x, y) / ideal * .12;
      a.dx -= x * pull; a.dy -= y * pull; b.dx += x * pull; b.dy += y * pull;
    }
    nodes.forEach(n => {
      const d = Math.hypot(n.dx, n.dy) || 1, move = Math.min(d, heat);
      n.x = Math.max(24, Math.min(W - 24, n.x + n.dx / d * move));
      n.y = Math.max(24, Math.min(H - 34, n.y + n.dy / d * move));
    });
  }
}

function graph() {
  const box = $("graph"), { nodes, edges } = visible();
  const W = Math.max(320, box.clientWidth), H = Math.min(640, 340 + nodes.length * 8);
  layout(nodes, edges, W, H);
  const at = new Map(nodes.map(n => [n.id, n]));
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": "Relations between the indicators; also listed below" });
  const tip = el("div", { className: "tip", hidden: true });
  const lines = edges.map(e => svg("line", { stroke: e.b.startsWith("network:") ? "#5b4a1c" : "#3f7a52", "stroke-width": 1.5,
    "stroke-dasharray": e.b.startsWith("network:") ? "4 4" : "" }));
  const groups = nodes.map(n => {
    const big = !!n.indicator, color = (KINDS[n.kind] || KINDS.other)[1];
    const label = svg("text", { "text-anchor": "middle", y: big ? 28 : 19 });
    label.textContent = clip(n.name, n.kind === "hash" ? 14 : big ? 40 : 26);
    const g = svg("g", { class: "node" },
      svg("circle", big ? { r: 13, fill: color, stroke: RINGS[n.indicator.light], "stroke-width": 5 } : { r: 7, fill: color }), label);
    return g;
  });
  const place = () => {
    nodes.forEach((n, i) => {
      groups[i].setAttribute("transform", `translate(${n.x},${n.y})`);
      // keep labels at the edges inside the picture
      groups[i].lastChild.setAttribute("text-anchor", n.x < 110 ? "start" : n.x > W - 110 ? "end" : "middle");
    });
    edges.forEach((e, i) => {
      const a = at.get(e.a), b = at.get(e.b);
      for (const [k, v] of [["x1", a.x], ["y1", a.y], ["x2", b.x], ["y2", b.y]]) lines[i].setAttribute(k, v);
    });
  };
  nodes.forEach((n, i) => {
    let dragging = false;
    groups[i].addEventListener("pointerenter", () => {
      const near = new Set([n.id]);
      edges.forEach(e => { if (e.a === n.id) near.add(e.b); if (e.b === n.id) near.add(e.a); });
      nodes.forEach((m, j) => groups[j].classList.toggle("faded", !near.has(m.id)));
      edges.forEach((e, j) => lines[j].classList.toggle("faded", e.a !== n.id && e.b !== n.id));
      tip.hidden = false;
      tip.replaceChildren(el("b", null, n.name), el("div", { className: "dim" },
        n.indicator ? `${n.kind} · ${n.indicator.badge}` : (KINDS[n.kind] || KINDS.other)[0]),
        ...edges.filter(e => e.a === n.id || e.b === n.id).slice(0, 12)
          .map(e => el("div", null, `${clip(at.get(e.a).name, 30)} ${e.why} ${clip(at.get(e.b).name, 30)}`)));
    });
    groups[i].addEventListener("pointerleave", () => {
      if (dragging) return;
      [...groups, ...lines].forEach(x => x.classList.remove("faded"));
      tip.hidden = true;
    });
    groups[i].addEventListener("pointerdown", e => { dragging = true; groups[i].setPointerCapture(e.pointerId); });
    groups[i].addEventListener("pointerup", () => { dragging = false; });
    groups[i].addEventListener("pointermove", e => {
      if (!dragging) return;
      const r = root.getBoundingClientRect();
      n.x = Math.max(10, Math.min(W - 10, (e.clientX - r.left) * W / r.width));
      n.y = Math.max(10, Math.min(H - 10, (e.clientY - r.top) * H / r.height));
      place();
    });
  });
  root.append(...lines, ...groups);
  place();
  box.replaceChildren(root, tip);
}

function glance() {
  const open = r => { // hand the search to the lookup page, keeping it out of the address bar
    sessionStorage.setItem("pending", JSON.stringify({ q: r.query, asTyped: false }));
    location.href = "/";
  };
  $("glance").replaceChildren(el("table", null,
    el("tr", null, ["Indicator", "Type", "Verdict", "Summary", "Country / network", "Tied to", ""].map(h => el("th", null, h))),
    results.map(r => r.error
      ? el("tr", null, el("td", { className: "what" }, defang(r.query)), el("td", { colSpan: 6, className: "dim" }, "Not looked up: " + r.error))
      : el("tr", null, el("td", { className: "what" }, r.safe), el("td", null, r.kind),
        el("td", null, el("span", { className: "v " + r.light, role: "img", title: r.badge, ariaLabel: r.badge }, el("i", null))),
        el("td", null, r.headline, r.flagged.length ? el("div", { className: "dim" }, "Flagged by " + r.flagged.join(", ")) : null),
        el("td", null, [r.country, r.network].filter(Boolean).join(" · ") || "—"),
        el("td", null, r.things.filter(t => (t.kind === "actor" || t.kind === "malware") && t.name.toLowerCase() !== r.value).slice(0, 5).map(t => el("div", null, t.name))),
        el("td", null, el("button", { type: "button", onclick: () => open(r) }, "Full lookup"))))));
}

// [kind, what is shared, the indicators that share it], most telling first
function linkRows() {
  const { nodes, edges } = network();
  const rows = [];
  for (const n of nodes.values()) if (!n.indicator && n.users > 1) rows.push([KINDS[n.kind][0], n.name,
    edges.filter(e => e.b === n.id).map(e => nodes.get(e.a).name)]);
  for (const e of edges) if (nodes.get(e.a).indicator && nodes.get(e.b).indicator)
    rows.push(["Direct", `${nodes.get(e.a).name} ${e.why} ${nodes.get(e.b).name}`, [nodes.get(e.a).name, nodes.get(e.b).name]]);
  const order = ["Direct", "Threat actor", "Malware", "OTX report", "Domain", "IP address", "Network (weak link)"];
  rows.sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0]) || b[2].length - a[2].length);
  return rows.map(([kind, what, who]) => [kind, what, [...new Set(who)]]);
}

function connections() {
  const rows = linkRows();
  $("links").replaceChildren(rows.length ? el("table", null,
    el("tr", null, ["Link", "What they share", "Indicators"].map(h => el("th", null, h))),
    rows.map(([kind, what, who]) => el("tr", null, el("td", null, kind), el("td", { className: "what" }, what),
      el("td", { className: "what" }, who.map(w => el("div", null, w))))))
    : el("p", { className: "dim" }, "No connections found between these. That does not prove they are unrelated."));
}

// the graph as it is on screen, turned into an image for the report
async function picture() {
  const shown = document.querySelector("#graph svg");
  if (!shown) return null;
  let [, , W, H] = shown.getAttribute("viewBox").split(" ").map(Number);
  const copy = shown.cloneNode(true);
  copy.querySelectorAll(".faded").forEach(n => n.classList.remove("faded"));
  const size = Math.round(11 * Math.max(1, W / 624)); // the page shrinks the picture; keep the labels readable
  const placed = [];
  for (const text of copy.querySelectorAll("text")) { // move a label down until it is clear of the others
    const [, x, y] = text.parentNode.getAttribute("transform").match(/\(([^,]+),([^)]+)\)/).map(Number);
    const width = text.textContent.length * size * .56, anchor = text.getAttribute("text-anchor");
    const left = x - (anchor === "start" ? 0 : anchor === "end" ? width : width / 2);
    let drop = Number(text.getAttribute("y"));
    while (placed.some(p => left < p.right && left + width > p.left && Math.abs(y + drop - p.y) < size)) drop += size;
    text.setAttribute("y", drop);
    placed.push({ left, right: left + width, y: y + drop });
    H = Math.max(H, Math.ceil(y + drop + 8));
  }
  copy.setAttribute("viewBox", `0 0 ${W} ${H}`); copy.setAttribute("width", W); copy.setAttribute("height", H);
  const style = svg("style", {}); // the page's stylesheet does not travel with the drawing
  style.textContent = `text{fill:#e6e8e7;font:${size}px Consolas,monospace;paint-order:stroke;stroke:#04100c;stroke-width:3px}`;
  copy.prepend(style, svg("rect", { width: W, height: H, fill: "#04100c" }));
  const image = new Image();
  image.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(new XMLSerializer().serializeToString(copy));
  await image.decode();
  const canvas = el("canvas", { width: W * 2, height: H * 2 }); // twice the size, so it stays sharp
  canvas.getContext("2d").drawImage(image, 0, 0, W * 2, H * 2);
  const width = Math.min(624, W);
  return { src: canvas.toDataURL("image/png"), width, height: Math.round(H * width / W) };
}

async function reportData() {
  const seen = new Set(visible().nodes.map(n => n.indicator ? (KINDS[n.kind] ? n.kind : "other") : n.kind));
  return { results, links: linkRows(), picture: await picture().catch(() => null),
    legend: Object.entries(KINDS).filter(([k]) => seen.has(k)).map(([, v]) => v) };
}

function reportButton() {
  $("report").replaceChildren(...Report.control("Save investigation report to Google Drive", async () => {
    const when = new Date(), count = results.filter(r => !r.error).length;
    return { name: `ThreatCat investigation - ${count} indicators - ${when.toISOString().slice(0, 10)}`,
      html: Report.investigation(await reportData(), when) };
  }));
}

// OTX pulses investigated before, offered while the page is empty
let pulseFeed = [];

function showFeed() {
  $("feedbox").hidden = !pulseFeed.length || results.length > 0 || $("run").disabled;
  $("pulses").replaceChildren(el("table", null,
    el("thead", null, el("tr", null, ...["Pulse", "Indicators", "Last run", "", ""].map(t => el("th", null, t)))),
    el("tbody", null, ...pulseFeed.map(p => {
      const url = "https://otx.alienvault.com/pulse/" + p.id;
      const go = el("button", { type: "button" }, "Investigate");
      go.addEventListener("click", () => { $("input").value = url; run(); });
      return el("tr", null, el("td", { className: "what" }, p.name), el("td", null, String(p.total)),
        el("td", null, new Date(p.ts * 1000).toLocaleDateString()),
        el("td", null, el("a", { href: url, target: "_blank", rel: "noreferrer noopener" }, "Open on OTX")),
        el("td", null, go));
    }))));
}

async function loadFeed() {
  try {
    pulseFeed = (await (await fetch("/api/pulses", { headers: { "X-Threatcat": "1" } })).json()).rows || [];
  } catch { /* the page works without it */ }
  showFeed();
}

function show() {
  $("results").hidden = !results.length;
  showFeed();
  $("reportbox").hidden = $("run").disabled || !results.some(r => !r.error); // only once a run has finished
  if (!results.length) return;
  const seen = new Set(visible().nodes.filter(n => !n.indicator).map(n => n.kind));
  $("legend").replaceChildren(
    ...Object.entries(KINDS).filter(([k]) => seen.has(k) || results.some(r => !r.error && (KINDS[r.kind] ? r.kind : "other") === k))
      .map(([, [name, color]]) => el("span", null, el("i", { style: `background:${color}` }), name)),
    ...Object.entries({ red: "Red verdict", yellow: "Yellow", green: "Green" })
      .map(([k, name]) => el("span", null, el("i", { className: "ring", style: `border-color:${RINGS[k]}` }), name)));
  glance(); graph(); connections();
}

async function run(fromFeed) {
  const queries = parse($("input").value);
  if (!queries.length || $("run").disabled) return;
  $("run").disabled = $("random").disabled = true;
  skipWait = false;
  replay = fromFeed === true;
  results = [];
  show();
  $("log").replaceChildren();
  $("hunt").hidden = false;
  $("status").classList.add("sr"); // the terminal shows it; screen readers still hear this line
  hunting(0, 0);
  const { list: found, notes } = await expand(queries);
  const list = found.slice(0, MAX);
  for (const [i, [query, pulses]] of list.entries()) {
    const position = `${i + 1} of ${list.length}`;
    $("status").textContent = `Looking up ${position}: ${defang(query)}`;
    hunting(i, list.length);
    const line = logLine(...busy(`${VERBS[i % VERBS.length]} ${defang(query)}`));
    try {
      const result = { query, ...digest(await lookUp(query, position)) };
      for (const p of pulses) { // tie it to the pulse it came from
        const key = "report:https://otx.alienvault.com/pulse/" + p.id;
        result.things = [...result.things.filter(t => t.key !== key), { key, kind: "report", name: p.name, why: "is listed in" }];
      }
      results.push(result);
      line.replaceChildren(el("b", null, "[+] "), el("span", { className: "v " + result.light, title: result.badge }, el("i", null)),
        ` ${result.safe} · ${result.headline}`);
    } catch (error) {
      results.push({ query, error: error.message });
      line.replaceChildren(el("b", null, "[!] "), `${defang(query)} · ${error.message}`);
    }
    hunting(i + 1, list.length);
    show();
  }
  if (list.length) { // a moment to see the cat get there
    logLine(el("b", null, "[✓] "), el("span", { className: "now" }, "hunt complete"));
    await pause(1400);
  }
  $("hunt").hidden = true;
  $("status").classList.remove("sr");
  $("status").textContent = [`Done: ${list.length} looked up.`, ...notes, found.length > MAX ? `Only the first ${MAX} were used.` : ""].join(" ");
  $("run").disabled = $("random").disabled = false;
  reportButton();
  show();
  loadFeed();
  try { sessionStorage.setItem("investigation", JSON.stringify({ input: $("input").value, results })); } catch { /* not kept */ }
}

$("run").addEventListener("click", () => run());

// five random indicators from the live feed. The feed holds them defanged and without query strings.
async function randomFive() {
  if ($("run").disabled) return;
  let rows = [];
  try {
    rows = (await (await fetch("/api/recent", { headers: { "X-Threatcat": "1" } })).json()).rows;
  } catch {
    $("status").textContent = "Could not reach the threatcat server.";
    return;
  }
  const pool = rows.map(r => r.indicator.replace(/\?…$/, "")).filter(v => !v.endsWith("…")); // cut-off ones cannot be rebuilt
  if (!pool.length) {
    $("status").textContent = "The live feed is empty. Look something up first.";
    return;
  }
  for (let i = pool.length - 1; i > 0; i--) { // shuffle
    const j = Math.floor(Math.random() * (i + 1));
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  $("input").value = pool.slice(0, 5).map(v => v.includes(",") ? `"${v}"` : v).join("\n");
  run(true);
}
$("random").addEventListener("click", randomFive);
// Enter investigates; Shift+Enter starts a new line
$("input").addEventListener("keydown", e => {
  if (e.key !== "Enter" || e.shiftKey || e.isComposing) return;
  e.preventDefault();
  run();
});
$("skip").addEventListener("click", () => { skipWait = true; });
$("clear").addEventListener("click", () => {
  results = []; $("input").value = ""; $("status").textContent = "";
  sessionStorage.removeItem("investigation");
  show();
});
$("everything").addEventListener("change", graph);
addEventListener("resize", () => results.length && graph());

// Clicking into this page (or reloading it) starts empty. Only the browser's Back button, such as after
// "Full lookup", brings the last investigation back.
try {
  if (performance.getEntriesByType("navigation")[0]?.type === "back_forward") {
    const saved = JSON.parse(sessionStorage.getItem("investigation"));
    if (saved) { $("input").value = saved.input; results = saved.results; reportButton(); show(); }
  } else {
    sessionStorage.removeItem("investigation");
    $("input").value = "";
  }
} catch { /* start fresh */ }
loadFeed();
