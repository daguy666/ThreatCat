// Build a report from a lookup and save it to the signed-in user's own Google Drive.
// Sign-in happens in Google's window. Only the public client ID is configured; there is
// no client secret, and the access token stays in this tab's memory.
const Report = (() => {
  const SCOPE = "https://www.googleapis.com/auth/drive.file"; // only files ThreatCat creates
  const UPLOAD = "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=webViewLink";
  let ready = null, token = null, expires = 0;

  // Feed data is untrusted, so everything placed in the report is escaped.
  const esc = v => String(v ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
  const defang = v => String(v).replace(/^http/i, "hxxp").replaceAll(".", "[.]").replaceAll("@", "[@]");
  const link = (url, text) => /^https:\/\//.test(url || "") ? `<a href="${esc(url)}" style="color:#7ddf55">${esc(text)}</a>` : esc(text);
  // Google Docs keeps tables, cell shading and inline styles, but little else from HTML.
  const TONE = { red: ["#2a1112", "#ff6b6b"], yellow: ["#2a2210", "#f2c230"], green: ["#10261a", "#54c424"],
    grey: ["#151d1b", "#9aa7a3"] };
  const BRAND = { dark: "#030a09", green: "#54c424", deep: "#1d5c0c", tint: "#10261a" };
  const LEVEL = { bad: "red", warn: "yellow", good: "green" };
  const INTERNAL = ["API use", "Requests left"]; // your quota counters do not belong in a report
  const LINE = "border:1pt solid #27472f";
  const TEXT = "#e6e8e7", DIM = "#8b9894", CARD = "#0b1513";

  const span = (text, style) => `<span style="${style}">${text}</span>`;
  const para = (text, style = "") => `<p style="margin:0 0 4pt;color:${TEXT};${style}">${text}</p>`;
  const small = text => para(esc(text), `font-size:9pt;color:${DIM}`);
  const list = rows => rows.length ? `<ul>${rows.map(r => `<li style="color:${TEXT}">${r}</li>`).join("")}</ul>` : "";
  const cell = (content, width, style = "") =>
    `<td style="width:${width}pt;padding:5pt 8pt;vertical-align:top;${LINE};background-color:${CARD};${style}">${content}</td>`;
  const table = rows => rows.length ? `<table style="border-collapse:collapse;width:468pt">${
    rows.map(r => `<tr>${r.join("")}</tr>`).join("")}</table>` : "";
  // a full-width colored bar: Docs keeps cell shading, so headings are one-cell tables
  const bar = (content, fill, edge) => table([[cell(content, 468, `background-color:${fill};border:1pt solid ${edge}`)]]);
  const heading = text => para("&nbsp;", "font-size:6pt") +
    bar(`<h2 style="font-size:13pt;color:#ffffff;margin:0">${esc(text)}</h2>`, BRAND.deep, BRAND.deep) +
    para("&nbsp;", "font-size:4pt");
  const columns = (...names) => names.map(([text, width]) =>
    cell(para(esc(text), "font-weight:bold;color:#54c424"), width, `background-color:${BRAND.dark}`));
  const facts = rows => table(rows.map(([k, v]) =>
    [cell(para(esc(k), `font-weight:bold;color:${BRAND.green}`), 120, `background-color:${BRAND.tint}`), cell(para(esc(v)), 348)]));

  // an actor's name is not an indicator, so it is left as written
  const subject = d => d.kind === "actor" ? d.value : defang(d.value);

  const clip = text => text.length > 70 ? text.slice(0, 70).trimEnd() + "…" : text;

  const fact = (d, name) => {
    for (const c of d.cards) for (const [k, v] of c.ok ? c.facts : []) if (k === name) return v;
    return "";
  };

  // "trojan.viking/looked" with types "trojan, worm, virus" reads as "Trojan / worm (viking), 58 of 69 engines"
  function threatName(d) {
    const label = fact(d, "Threat label"), types = fact(d, "Threat type").split(", ").filter(Boolean).slice(0, 2);
    const family = label.split(".")[1]?.split("/")[0] || "";
    const kind = types.join(" / ");
    let text = kind ? kind[0].toUpperCase() + kind.slice(1) + (family ? ` (${family})` : "") : label;
    const counts = fact(d, "Engine results").match(/\d+/g)?.map(Number);
    if (text && counts) text += `, ${counts[0] + counts[1]} of ${counts.reduce((a, b) => a + b, 0)} engines`;
    return { text, family };
  }

  // a 64-character hash makes a file hard to find in Drive
  function fileName(d, when) {
    const family = threatName(d).family;
    const what = d.kind === "hash" ? (family ? family + " - " : "") + d.value.slice(0, 12) : subject(d).slice(0, 60);
    return `ThreatCat report - ${what} - ${when.toISOString().slice(0, 10)}`;
  }

  // engine results read best as two columns: who said it, and what they called it
  const engines = items => table([columns(["Engine", 160], ["What it found", 308]), ...items.map(i => {
    const [name, ...found] = i.text.split(": ");
    return [cell(para(esc(name), "font-weight:bold"), 160), cell(para(esc(found.join(": ")), `color:${TONE.red[1]}`), 308)];
  })]);

  // indented lines show which process started which
  const processes = (nodes, depth = 0) => nodes.map(n =>
    para((depth ? "└ " : "") + esc(n.name), `margin:0 0 2pt ${depth * 18}pt;font-family:Courier New;font-size:9pt`) +
    processes(n.children, depth + 1)).join("");
  const chain = stages => table([columns(["Stage", 120], ["Techniques seen", 348]), ...stages.map(s =>
    [cell(para(esc(s.stage), `font-weight:bold;color:${BRAND.green}`), 120), cell(para(esc(s.steps.join(" · "))), 348)])]);

  const SEVERITY = { critical: "red", high: "red", medium: "yellow", low: "green", unknown: "grey" };
  const cveTable = rows => table([columns(["Score", 75], ["CVE", 105], ["Summary (unconfirmed match)", 288]), ...rows.map(r => {
    const [fill, ink] = TONE[SEVERITY[r.severity]];
    return [cell(para(esc(r.score === null ? "?" : r.score.toFixed(1)) + " " + esc(r.severity), `font-weight:bold;color:${ink}`), 75,
      `background-color:${fill}`), cell(para(link(r.url, r.id)), 105), cell(para(esc(r.summary)), 288)];
  })]);

  function details(c) {
    const tone = c.ok && c.flag ? TONE[LEVEL[c.flag.level]] : null;
    const [fill, ink] = tone || TONE.grey;
    const out = [para("&nbsp;", "font-size:6pt"),
      bar(`<h3 style="font-size:12pt;color:${ink};margin:0">${esc(c.title)}</h3>`, fill, ink)];
    if (tone) out.push(para(span(esc(c.flag.title), `color:${ink};font-weight:bold`)));
    if (!c.ok) out.push(small("Unavailable: " + c.error));
    else {
      if (c.failed) out.push(para(`<b>${esc(c.failed)}</b>. This can happen for multiple reasons:`), list(c.reasons.map(esc)));
      if (c.tldr) out.push(small("TL;DR"), ...c.tldr.split("\n").map(small));
      out.push(facts(c.facts.filter(([k]) => !INTERNAL.includes(k))),
        ...c.chips.map(g => para(`<b>${esc(g.label)}:</b> ${esc(g.items.join(" · "))}`, "font-size:10pt")),
        c.title === "VirusTotal" ? engines(c.items)
          : list(c.items.slice(0, 5).map(i => link(i.url, i.text) + (i.sub ? " " + span(esc(clip(i.sub)), `color:${DIM};font-size:9pt`) : "")))
            + (c.items.length > 5 ? small(`${c.items.length - 5} more not shown.`) : ""),
        c.note ? small(c.note) : "");
    }
    if (c.cves?.length) out.push(cveTable(c.cves));
    if (c.tree?.length) out.push(para("<b>Process tree</b>"), processes(c.tree));
    if (c.chain?.length) out.push(para("<b>Attack stages (MITRE ATT&amp;CK)</b>"), chain(c.chain));
    if (c.footer.url) out.push(para(link(c.footer.url, c.footer.label), "font-size:9pt"));
    return out.join("");
  }

  const banner = () => bar(para(span("Threat", "color:#ffffff") + span("Cat", `color:${BRAND.green}`), "font-size:30pt;font-weight:bold;margin:0") +
    para("THREAT INTEL &nbsp;|&nbsp; OSINT &nbsp;|&nbsp; INVESTIGATION", `font-size:9pt;color:${BRAND.green};margin:0`), BRAND.dark, BRAND.green);
  const page = out => `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body bgcolor="${BRAND.dark}" style="background-color:${BRAND.dark};font-family:Arial;font-size:10.5pt;color:${TEXT}">${out.join("")}</body></html>`;

  // Several indicators at once: what each is, how they connect, and what to do.
  // inv = { results, links: [[kind, what, [indicators]]], picture: {src, width, height} | null, legend: [[name, color]] }
  function investigation(inv, when) {
    const done = inv.results.filter(r => !r.error), failed = inv.results.filter(r => r.error);
    const tally = light => done.filter(r => r.light === light).length;
    const worst = ["red", "yellow", "green"].find(tally) || "grey";
    const [fill, ink] = TONE[worst];
    const word = light => light === "grey" ? "NO VERDICT" : light.toUpperCase();
    const ties = r => r.things.filter(t => t.kind === "actor" || t.kind === "malware").slice(0, 5).map(t => t.name).join(", ");
    const out = [banner(), para("&nbsp;", "font-size:6pt"),
      table([[
        cell(para(esc(word(worst)), "font-size:20pt;font-weight:bold;color:#030a09;text-align:center"), 120,
          `background-color:${ink};border:1.5pt solid ${ink};vertical-align:middle`),
        cell(para(`Investigation of ${done.length} indicator${done.length === 1 ? "" : "s"}`, `font-size:15pt;font-weight:bold;color:${ink}`) +
          para(esc(`${tally("red")} red, ${tally("yellow")} yellow, ${tally("green")} green. ${inv.links.length} connection${inv.links.length === 1 ? "" : "s"} found.`)),
          348, `background-color:${fill};border:1.5pt solid ${ink}`)]]),
      para("&nbsp;"), facts([["Checked", when.toLocaleString()]]),
      heading("At a glance"), table([columns(["Indicator", 150], ["Type", 45], ["Verdict", 55], ["Summary", 218]), ...done.map(r => {
        const [bg, fg] = TONE[r.light] || TONE.grey;
        return [cell(para(esc(r.safe), "font-weight:bold;font-size:9pt"), 150), cell(para(esc(r.kind), "font-size:9pt"), 45),
          cell(para(esc(word(r.light)), `font-weight:bold;color:${fg};font-size:9pt`), 55, `background-color:${bg}`),
          cell(para(esc(r.headline), "font-size:9pt") + (r.flagged.length ? small("Flagged by " + r.flagged.join(", ")) : "")
            + ([r.country, r.network].some(Boolean) ? small([r.country, r.network].filter(Boolean).join(" · ")) : "")
            + (ties(r) ? small("Tied to: " + ties(r)) : ""), 218)];
      })])];
    if (failed.length) out.push(small("Not looked up: " + failed.map(r => `${defang(r.query.split(/[?#]/)[0])} (${r.error})`).join("; ")));
    out.push(heading("Relations graph"));
    if (inv.picture) {
      out.push(para(`<img src="${inv.picture.src}" width="${inv.picture.width}" height="${inv.picture.height}">`),
        para(inv.legend.map(([name, color]) => span("●", `color:${color}`) + " " + esc(name)).join("&nbsp;&nbsp; "), "font-size:9pt"),
        small("A ring shows the indicator's verdict. A line means a source connects the two; it is a lead, not proof."));
    } else out.push(small("The picture could not be drawn; the connections are listed below."));
    out.push(heading("What connects them"), inv.links.length
      ? table([columns(["Link", 80], ["What they share", 190], ["Indicators", 198]), ...inv.links.map(([kind, what, who]) =>
        [cell(para(esc(kind), "font-size:9pt"), 80), cell(para(esc(what), "font-weight:bold;font-size:9pt"), 190),
          cell(who.map(w => para(esc(w), "font-size:9pt")).join(""), 198)])])
      : small("No connections found between these. That does not prove they are unrelated."));

    // advice for whatever was flagged, without repeating a step
    const advice = new Map();
    for (const r of done.filter(r => r.light === "red" || r.light === "yellow"))
      for (const g of r.actions?.groups || []) {
        if (!advice.has(g.when)) advice.set(g.when, new Set());
        g.steps.forEach(step => advice.get(g.when).add(step));
      }
    if (advice.size) out.push(heading("What to do"), ...[...advice].map(([when_, steps]) =>
      para(`<b>${esc(when_)}</b>`) + list([...steps].map(esc))));

    out.push(`<hr style="page-break-before:always">`, heading("Details by indicator"), ...done.map(r => {
      const [bg, fg] = TONE[r.light] || TONE.grey;
      return para("&nbsp;", "font-size:6pt") + bar(`<h3 style="font-size:11pt;color:${fg};margin:0">${esc(r.safe)}</h3>`, bg, fg)
        + (r.things.length ? table(r.things.map(t => [cell(para(esc(t.why === "is" ? "is" : t.why), `color:${BRAND.green};font-size:9pt`), 120,
          `background-color:${BRAND.tint}`), cell(para(esc(t.name), "font-size:9pt"), 348)])) : small("No related items were reported."));
    }));
    out.push(`<hr>`, small("A match is evidence, not proof, and a clean result does not guarantee safety. Generated by ThreatCat."));
    return page(out);
  }

  function html(d, when) {
    const t = d.tldr, v = d.verdict;
    const headline = t.headline || (v.level === "none" && t.light === "yellow" ? "Not enough to tell" : v.title);
    const [fill, ink] = TONE[t.light] || TONE.grey;
    const out = [
      banner(),
      para("&nbsp;", "font-size:6pt"),
      table([[
        cell(para(esc(t.badge || t.light.toUpperCase()), "font-size:22pt;font-weight:bold;color:#030a09;text-align:center"), 120,
          `background-color:${ink};border:1.5pt solid ${ink};vertical-align:middle`),
        cell(para(esc(threatName(d).text || headline), `font-size:15pt;font-weight:bold;color:${ink}`) +
          para(esc(t.detail || v.detail), ""), 348, `background-color:${fill};border:1.5pt solid ${ink}`)]]),
      para("&nbsp;"),
      facts([["Indicator", subject(d)], ["Type", d.kind], ["Checked", when.toLocaleString()],
        ...(d.ips.length ? [["Resolves to", d.ips.map(defang).join(", ")]] : []),
        ...[["File type", "File type"], ["File size", "Size"], ["First submitted", "First submitted"]]
          .filter(([, name]) => d.kind === "hash" && fact(d, name)).map(([label, name]) => [label, fact(d, name)])])];
    if (t.rows.length) {
      out.push(heading("At a glance"), table([columns(["Source", 160], ["Result", 80], ["Why", 228]), ...t.rows.map(r => {
        const [bg, fg] = TONE[r.light];
        return [cell(para(esc(r.source), "font-weight:bold"), 160),
          cell(para(esc(r.light === "grey" ? "NO ANSWER" : r.light.toUpperCase()), `font-weight:bold;color:${fg}`), 80,
            `background-color:${bg}`),
          cell(para(esc(r.why)), 228)];
      })]));
    }
    if (d.related) {
      const r = d.related;
      const rows = [...r.actors.map(a => ["Actor", a.name, a.why]), ...r.malware.map(m => ["Malware", m.name, m.why])];
      out.push(heading("Related actors and campaigns"), small("Leads from the sources, not proof of who is behind it."));
      if (rows.length) out.push(table([columns(["Type", 70], ["Name", 120], ["Why it is listed", 278]),
        ...rows.map(([type, name, why]) => [cell(para(esc(type)), 70),
          cell(para(esc(name), "font-weight:bold"), 120), cell(para(esc(why)), 278)])]));
      out.push(list(r.reports.map(p => link(p.url, p.name) + " " + span(esc(p.date), `color:${DIM};font-size:9pt`))));
    }
    if (d.actions) {
      out.push(heading("What to do"), para(esc(d.actions.lead)),
        ...d.actions.groups.map(g => para(`<b>${esc(g.when)}</b>`) + list(g.steps.map(esc))));
    }
    out.push(`<hr style="page-break-before:always">`, heading("Technical details"), ...d.cards.filter(c => !c.empty).map(details));
    const empty = d.cards.filter(c => c.empty);
    if (empty.length) out.push(heading("No results from these sources"), ...empty.map(details));
    if (d.off.length) out.push(small("Not checked (no key): " + d.off.map(o => o.title).join(", ")));
    out.push(`<hr>`, small("A match is evidence, not proof, and a clean result does not guarantee safety. "
      + "Generated by ThreatCat."));
    return page(out);
  }

  // Loaded before the button is pressed: a sign-in window opened after a wait gets blocked.
  function prepare() {
    ready ??= (async () => {
      const res = await fetch("/api/config", { headers: { "X-Threatcat": "1" } });
      const id = (await res.json()).google_client_id;
      if (!id) return null;
      await new Promise((done, fail) => document.head.append(Object.assign(document.createElement("script"),
        { src: "https://accounts.google.com/gsi/client", onload: done, onerror: fail })));
      return id;
    })().catch(error => { ready = null; throw error; });
    return ready;
  }

  function signIn(clientId) {
    if (token && Date.now() < expires) return Promise.resolve(token);
    return new Promise((done, fail) => google.accounts.oauth2.initTokenClient({
      client_id: clientId,
      scope: SCOPE,
      callback: r => {
        if (r.error || !google.accounts.oauth2.hasGrantedAllScopes(r, SCOPE)) return fail(new Error("Drive access was not granted."));
        token = r.access_token;
        expires = Date.now() + (r.expires_in - 60) * 1000;
        done(token);
      },
      error_callback: () => fail(new Error("The Google sign-in window was closed or blocked.")),
    }).requestAccessToken());
  }

  async function upload(name, content, access) {
    const boundary = "threatcat" + crypto.randomUUID();
    const meta = { name,
      mimeType: "application/vnd.google-apps.document" }; // Drive converts the HTML to a Google Doc
    const body = [`--${boundary}`, "Content-Type: application/json; charset=UTF-8", "", JSON.stringify(meta),
      `--${boundary}`, "Content-Type: text/html; charset=UTF-8", "", content, `--${boundary}--`, ""].join("\r\n");
    const res = await fetch(UPLOAD, { method: "POST", body,
      headers: { Authorization: "Bearer " + access, "Content-Type": "multipart/related; boundary=" + boundary } });
    fetch(`/api/drive-used?ok=${res.ok ? 1 : 0}&status=${res.status}`, { method: "POST", headers: { "X-Threatcat": "1" } }); // for the dashboard
    if (res.status === 401) token = null;
    if (!res.ok) throw new Error(`Google Drive refused the upload (HTTP ${res.status}).`);
    return (await res.json()).webViewLink;
  }

  // The save button and its status line. build() is called after sign-in and returns { name, html }.
  function control(label, build) {
    const button = el("button", { type: "button", disabled: true }, label);
    const status = el("p", { className: "dim" });
    if (!["localhost", "127.0.0.1"].includes(location.hostname)) {
      status.textContent = "Saving to Drive only works in the browser on the PC that runs ThreatCat.";
      return [button, status];
    }
    prepare().then(clientId => {
      if (!clientId) {
        status.textContent = "Not set up yet. Add GOOGLE_CLIENT_ID to .env; the steps are in the ThreatCat README.";
        return;
      }
      button.disabled = false;
      button.addEventListener("click", async () => {
        button.disabled = true;
        status.textContent = "Saving…";
        try {
          const access = await signIn(clientId); // first, while the click can still open Google's window
          const { name, html: content } = await build();
          const url = await upload(name, content, access);
          status.replaceChildren("Saved. ", el("a", { href: url, target: "_blank", rel: "noreferrer noopener" }, "Open in Google Drive"));
        } catch (error) {
          status.textContent = error.message;
        }
        button.disabled = false;
      });
    }).catch(() => { status.textContent = "Could not load Google sign-in. Check your connection."; });
    return [button, status];
  }

  // for one lookup
  function panel(d) {
    const when = new Date();
    return el("section", null, el("h2", null, "Report"),
      control("Save report to Google Drive", () => ({ name: fileName(d, when), html: html(d, when) })));
  }

  return { panel, html, control, investigation };
})();
