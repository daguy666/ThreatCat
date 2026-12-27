// The API usage dashboard. Numbers come from /api/usage; nothing here leaves this server.
const RANGES = [["1h", "1 hour"], ["12h", "12 hours"], ["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"], ["90d", "90 days"]];
// validated for colour-blind separation on this background; a service keeps its colour when others are hidden
const COLORS = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"];
const hidden = new Set(), hiddenTypes = new Set();
let span = "24h", data = null;

const $ = id => document.getElementById(id);
function el(tag, attrs, ...kids) {
  const node = document.createElement(tag);
  Object.assign(node, attrs || {});
  node.append(...kids.flat(Infinity).filter(k => k !== null && k !== undefined && k !== ""));
  return node;
}
function svg(tag, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}
const colorOf = (group, set = data) => COLORS[set.groups.indexOf(group)];
const swatch = (group, set) => el("span", { className: "swatch", style: `background:${colorOf(group, set)}` });
const sum = list => list.reduce((a, b) => a + b, 0);
const shown = (set = data, off = hidden) => set.groups.filter(g => !off.has(g));
const clockTime = ts => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const label = ts => data.width >= 86400 ? new Date(ts * 1000).toLocaleDateString([], { month: "short", day: "numeric" })
  : data.width >= 10800 ? new Date(ts * 1000).toLocaleDateString([], { weekday: "short", day: "numeric" }) + " " + clockTime(ts)
  : clockTime(ts);

function toggle(group, off) { off.has(group) ? off.delete(group) : off.add(group); draw(); }
function isolate(group, set, off) {
  const visible = shown(set, off), alone = visible.length === 1 && visible[0] === group;
  off.clear();
  if (!alone) set.groups.filter(g => g !== group).forEach(g => off.add(g));
  draw();
}

function legend(id, set, off) {
  $(id).replaceChildren(...set.groups.map(g => el("span", { className: "key" },
    el("button", { className: off.has(g) ? "off" : "", title: "Show or remove", onclick: () => toggle(g, off) },
      swatch(g, set), `${g} ${sum(set.series[g])}`),
    el("button", { title: "Show only this one (again to show all)", onclick: () => isolate(g, set, off) }, "only"))),
    off.size ? el("button", { onclick: () => { off.clear(); draw(); } }, "Show all") : "");
}

function chart(id, set, off, unit) {
  const box = $(id), groups = shown(set, off);
  const W = Math.max(320, box.clientWidth), H = 300, left = 40, bottom = 24, top = 10;
  const totals = set.buckets.map((_, i) => sum(groups.map(g => set.series[g][i])));
  const max = Math.max(4, ...totals), nice = Math.ceil(max / 4) * 4;
  const step = (W - left) / set.buckets.length, bar = Math.max(1, Math.min(24, step - 2));
  const y = v => top + (H - top - bottom) * (1 - v / nice);
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": `Stacked column chart of ${unit}` });
  for (let i = 0; i <= 4; i++) {
    const v = nice * i / 4;
    root.append(svg("line", { x1: left, x2: W, y1: y(v), y2: y(v), stroke: "#1c3a2a" }));
    const text = svg("text", { x: left - 6, y: y(v) + 4, "text-anchor": "end" });
    text.textContent = v;
    root.append(text);
  }
  const every = Math.ceil(set.buckets.length / Math.max(2, Math.floor(W / 110)));
  set.buckets.forEach((ts, i) => {
    const x = left + i * step + (step - bar) / 2;
    let base = 0;
    const stack = groups.filter(g => set.series[g][i]);
    stack.forEach((g, n) => {
      const y1 = y(base + set.series[g][i]), y0 = y(base) - (n ? 2 : 0); // 2px gap between segments
      const h = Math.max(1, y0 - y1), r = n === stack.length - 1 ? Math.min(4, bar / 2, h) : 0; // rounded top end only
      root.append(svg("path", { fill: colorOf(g, set),
        d: `M${x} ${y0}v${-(h - r)}q0 ${-r} ${r} ${-r}h${bar - 2 * r}q${r} 0 ${r} ${r}v${h - r}z` }));
      base += set.series[g][i];
    });
    // not next to the right edge, where a label would be cut off
    if (i % every === 0 && i < set.buckets.length - every / 2) {
      const text = svg("text", { x: x, y: H - 6 });
      text.textContent = label(ts);
      root.append(text);
    }
  });
  const cursor = svg("rect", { y: top, height: H - top - bottom, width: step, fill: "rgba(84,196,36,.12)", visibility: "hidden" });
  root.prepend(cursor);
  const tip = el("div", { className: "tip", hidden: true });
  root.addEventListener("pointermove", e => {
    const px = (e.clientX - root.getBoundingClientRect().left) * W / root.getBoundingClientRect().width;
    const i = Math.floor((px - left) / step);
    if (i < 0 || i >= set.buckets.length) return;
    cursor.setAttribute("x", left + i * step);
    cursor.setAttribute("visibility", "visible");
    tip.hidden = false;
    tip.replaceChildren(el("div", null, el("b", null, label(set.buckets[i])), el("span", null, `${totals[i]} ${unit}`)),
      ...groups.filter(g => set.series[g][i]).map(g => el("div", null, swatch(g, set), g, el("span", null, set.series[g][i]))));
    const at = (left + i * step) * box.clientWidth / W;
    tip.style.left = (at > box.clientWidth / 2 ? at - tip.offsetWidth - 8 : at + step + 8) + "px";
  });
  root.addEventListener("pointerleave", () => { tip.hidden = true; cursor.setAttribute("visibility", "hidden"); });
  box.replaceChildren(root, tip, sum(totals) ? "" : el("p", { className: "dim" }, `No ${unit} in this range. Run a lookup and it will show here.`));
}

function tiles() {
  const rows = data.detail.filter(r => !hidden.has(r.group));
  const calls = sum(rows.map(r => r.calls)), errors = sum(rows.map(r => r.errors));
  const busiest = shown().map(g => [g, sum(data.series[g])]).sort((a, b) => b[1] - a[1])[0];
  const tile = (title, value, sub) => el("section", { className: "tile" }, el("h2", null, title), el("b", null, value), el("small", null, sub));
  $("tiles").replaceChildren(
    tile("Total calls", calls.toLocaleString(), "in " + RANGES.find(r => r[0] === span)[1]),
    tile("Failed", errors.toLocaleString(), calls ? `${(100 * errors / calls).toFixed(1)}% of calls` : "no calls yet"),
    tile("Busiest", busiest && busiest[1] ? busiest[0] : "—", busiest && busiest[1] ? `${busiest[1]} calls` : "no calls yet"),
    tile("Active services", shown().filter(g => sum(data.series[g])).length, `of ${data.groups.length} tracked`));
}

function table() {
  const rows = data.detail.filter(r => !hidden.has(r.group));
  $("table").replaceChildren(!rows.length ? el("p", { className: "dim" }, "Nothing to list.") : el("table", null,
    el("tr", null, el("th", null, "Endpoint"), el("th", { className: "n" }, "Calls"), el("th", { className: "n" }, "Failed"), el("th", { className: "n" }, "Last")),
    rows.map(r => el("tr", null, el("td", null, swatch(r.group), " ", r.api), el("td", { className: "n" }, r.calls),
      el("td", { className: "n " + (r.errors ? "fail" : "") }, r.errors), el("td", { className: "n" }, clockTime(r.last))))));
}

function meters() {
  const meter = (name, used, cap) => {
    const share = Math.min(1, used / cap);
    return el("div", { className: "meter" }, el("div", null, el("span", null, name), el("span", null, `${used} / ${cap}`)),
      el("i", null, el("s", { style: `width:${share * 100}%;background:${share > .9 ? "var(--bad)" : share > .7 ? "var(--warn)" : "var(--accent)"}` })));
  };
  const vt = [...data.virustotal.matchAll(/(\d+)\/(\d+) (this minute|today|this month)/g)];
  const reported = data.limits.map(l => l.cap ? meter(`${l.api} (used, as of ${clockTime(l.ts)})`, l.cap - l.left, l.cap)
    : el("div", { className: "meter" }, el("div", null, el("span", null, l.api), el("span", null, `${l.left} left at ${clockTime(l.ts)}`))));
  $("meters").replaceChildren(...vt.map(m => meter("VirusTotal " + m[3], +m[1], +m[2])),
    meter("urlscan.io searches today (UTC)", data.today["urlscan.io search"] || 0, 1000),
    meter("urlscan.io private scans today (UTC)", data.today["urlscan.io private scan"] || 0, 50), ...reported);
}

function feed() {
  $("feed").replaceChildren(...data.recent.map(c => {
    const state = c.ok ? "✓ ok" : c.held ? "‖ not sent" : "✕ failed";
    const row = el("li", null, el("span", { className: "dim" }, clockTime(c.ts)), el("span", null, c.api),
      el("span", { className: c.ok ? "ok" : c.held ? "held" : "fail" }, state));
    if (!c.ok) { // hover, tap or tab to it to see why
      row.className = "why";
      row.tabIndex = 0;
      row.dataset.why = c.why || "No reason was saved: this happened before reasons were recorded.";
      row.setAttribute("aria-label", `${c.api} ${state.slice(2)}: ${row.dataset.why}`);
    }
    return row;
  }));
}

const STATES = { good: "GOOD", failed: "FAILED", paused: "PAUSED", off: "NOT SET UP", idle: "NOT USED YET" };

// every integration and how its last call went, whatever time range is chosen
function board() {
  const rows = data.integrations || [];
  $("tally").replaceChildren(...Object.entries(STATES).map(([state, word]) => {
    const n = rows.filter(r => r.state === state).length;
    return n ? el("span", { className: state, style: "color:var(--tone)" }, `${n} ${word}`) : null;
  }).filter(Boolean));
  $("board").replaceChildren(...rows.map(r => {
    const when = r.ts ? new Date(r.ts * 1000) : null;
    const time = !when ? "—" : when.toDateString() === new Date().toDateString() ? clockTime(r.ts)
      : when.toLocaleDateString([], { month: "numeric", day: "numeric" });
    const row = el("li", { className: r.state }, el("span", { className: "led" }), el("span", null, r.name),
      el("span", { className: "lead" }), el("b", null, STATES[r.state]), el("time", null, time));
    if (r.why) { // hover, tap or tab to it to see why
      row.classList.add("why");
      row.tabIndex = 0;
      row.dataset.why = r.why;
      row.setAttribute("aria-label", `${r.name}: ${STATES[r.state]}. ${r.why}`);
    }
    return row;
  }));
}

// a tiny column trend for one indicator
function spark(values) {
  const W = 120, H = 22, max = Math.max(...values, 1), step = W / values.length;
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: "spark" });
  root.append(svg("line", { x1: 0, x2: W, y1: H - .5, y2: H - .5, stroke: "#1c3a2a" }));
  values.forEach((v, i) => {
    if (v) root.append(svg("rect", { x: i * step, width: Math.max(1.5, step - 1), y: H - Math.max(2, v / max * H),
      height: Math.max(2, v / max * H), fill: "#54c424" }));
  });
  return root;
}

// every spike in one box: the busiest few, and the rest behind a button
const SPIKES_SHOWN = 5;
let allSpikes = false;
function spikeAlert(list) {
  const more = list.length > SPIKES_SHOWN && el("button", { type: "button", ariaExpanded: String(allSpikes), onclick: () => {
    allSpikes = !allSpikes;
    spikeAlert(list);
    $("spikes").querySelector("button").focus();
  } }, allSpikes ? "Show less" : `+${list.length - SPIKES_SHOWN} more`);
  $("spikes").replaceChildren(...(!list.length ? [] : [el("div", { className: "alert" },
    el("b", null, `▲ ${list.length} SPIKE${list.length === 1 ? "" : "S"} IN 24 HOURS`),
    (allSpikes ? list : list.slice(0, SPIKES_SHOWN)).map(s =>
      el("span", { className: "chip what", title: `Submitted ${s.today} times in 24 hours (usual day: ${s.usual})` },
        s.indicator, el("b", null, ` ×${s.today}`))),
    more || null)]));
}

const REPEATS_SHOWN = 5;
let allRepeats = false;

// indicators arrive already defanged and are only ever shown as text
function submissions() {
  const subs = data.submissions;
  legend("sublegend", subs, hiddenTypes);
  chart("subchart", subs, hiddenTypes, "submissions");
  $("subcount").textContent = `${subs.total} submitted, ${subs.unique} different, in ${RANGES.find(r => r[0] === span)[1]}`;
  spikeAlert(subs.spikes);
  const rows = subs.top.filter(r => r.count > 1 && !hiddenTypes.has(r.kind));
  const toggle = rows.length > REPEATS_SHOWN && el("button", { type: "button", ariaExpanded: String(allRepeats), onclick: () => {
    allRepeats = !allRepeats;
    submissions();
    $("repeats").querySelector("button").focus();
  } }, allRepeats ? "Show fewer" : `Show all ${rows.length}`);
  const verdict = light => { // just the circle; the word is there on hover and for screen readers
    const dot = el("span", { className: "v " + light, title: light.toUpperCase(), role: "img" }, el("i", null));
    dot.setAttribute("aria-label", light.toUpperCase());
    return dot;
  };
  $("repeats").replaceChildren(!rows.length ? el("p", { className: "dim" }, "Nothing was submitted more than once in this range.") : el("table", null,
    el("tr", null, el("th", null, "Indicator"), el("th", null, "Type"), el("th", { className: "n" }, "Times"),
      el("th", { className: "wideonly" }, "Trend"), el("th", null, "Verdict"), el("th", { className: "n wideonly" }, "Last")),
    (allRepeats ? rows : rows.slice(0, REPEATS_SHOWN)).map(r => el("tr", { className: r.spike ? "hot" : "" },
      el("td", { className: "what" }, r.spike ? el("b", { className: "fail" }, "▲ ") : null, r.indicator),
      el("td", null, r.kind), el("td", { className: "n" }, r.count), el("td", { className: "wideonly" }, spark(r.spark)),
      el("td", null, verdict(r.light)), el("td", { className: "n wideonly" }, new Date(r.last * 1000).toLocaleString([], { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }))))));
  if (toggle) $("repeats").append(toggle);
}

function draw() { board(); legend("legend", data, hidden); tiles(); chart("chart", data, hidden, "calls"); submissions(); table(); meters(); feed(); }

async function refresh() {
  try {
    const res = await fetch(`/api/usage?range=${span}&tz=${-new Date().getTimezoneOffset()}`, { headers: { "X-Threatcat": "1" } });
    if (!res.ok) throw new Error();
    data = await res.json();
    $("live").replaceChildren(el("span", { className: "pulse" }), "LIVE · updates every 10 s");
    $("since").textContent = (data.since ? `Counting since ${new Date(data.since * 1000).toLocaleString()}. ` : "Counting starts with your next lookup. ")
      + "Only calls made by ThreatCat are counted. Submissions are stored defanged.";
    draw();
  } catch {
    $("live").replaceChildren(el("span", { className: "pulse down" }), "OFFLINE · cannot reach ThreatCat");
  }
}

$("ranges").replaceChildren(...RANGES.map(([key, text]) => el("button", { ariaPressed: String(key === span), onclick: event => {
  span = key;
  [...$("ranges").children].forEach(b => b.ariaPressed = String(b === event.target));
  refresh();
} }, text)));
setInterval(() => { $("clock").textContent = new Date().toLocaleTimeString(); }, 1000);
setInterval(() => { if (!document.hidden && !document.querySelector(".chart:hover, .why:hover, .why:focus-visible")) refresh(); }, 10000);
addEventListener("resize", () => data && draw());
refresh();
