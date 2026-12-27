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
  const link = (url, text) => /^https:\/\//.test(url || "") ? `<a href="${esc(url)}">${esc(text)}</a>` : esc(text);
  // Google Docs keeps tables, cell shading and inline styles, but little else from HTML.
  const TONE = { red: ["#fdecea", "#b3261e"], yellow: ["#fff4d6", "#8a5a00"], green: ["#e8f5e3", "#2e7d14"],
    grey: ["#eef0ef", "#55605c"] };
  const LEVEL = { bad: "red", warn: "yellow", good: "green" };
  const INTERNAL = ["API use", "Requests left"]; // your quota counters do not belong in a report
  const LINE = "border:1pt solid #d5dbd8";

  const span = (text, style) => `<span style="${style}">${text}</span>`;
  const para = (text, style = "") => `<p style="margin:0 0 4pt;${style}">${text}</p>`;
  const small = text => para(esc(text), "font-size:9pt;color:#6b7773");
  const list = rows => rows.length ? `<ul>${rows.map(r => `<li>${r}</li>`).join("")}</ul>` : "";
  const cell = (content, width, style = "") =>
    `<td style="width:${width}pt;padding:5pt 8pt;vertical-align:top;${LINE};${style}">${content}</td>`;
  const table = rows => rows.length ? `<table style="border-collapse:collapse;width:468pt">${
    rows.map(r => `<tr>${r.join("")}</tr>`).join("")}</table>` : "";
  const heading = text => `<h2 style="font-size:14pt;color:#1d5c0c;margin:18pt 0 6pt">${esc(text)}</h2>`;
  const facts = rows => table(rows.map(([k, v]) =>
    [cell(para(esc(k), "font-weight:bold;color:#55605c"), 120, "background-color:#f4f6f5"), cell(para(esc(v)), 348)]));

  // an actor's name is not an indicator, so it is left as written
  const subject = d => d.kind === "actor" ? d.value : defang(d.value);

  const clip = text => text.length > 70 ? text.slice(0, 70).trimEnd() + "…" : text;

  function details(c) {
    const tone = c.ok && c.flag ? TONE[LEVEL[c.flag.level]] : null;
    const out = [`<h3 style="font-size:12pt;margin:14pt 0 4pt">${esc(c.title)}</h3>`];
    if (tone) out.push(para(span(esc(c.flag.title), `color:${tone[1]};font-weight:bold`)));
    if (!c.ok) out.push(small("Unavailable: " + c.error));
    else {
      out.push(facts(c.facts.filter(([k]) => !INTERNAL.includes(k))),
        ...c.chips.map(g => para(`<b>${esc(g.label)}:</b> ${esc(g.items.join(" · "))}`, "font-size:10pt")),
        list(c.items.slice(0, 5).map(i => link(i.url, i.text) + (i.sub ? " " + span(esc(clip(i.sub)), "color:#6b7773;font-size:9pt") : ""))),
        c.items.length > 5 ? small(`${c.items.length - 5} more not shown.`) : "",
        c.note ? small(c.note) : "");
    }
    if (c.footer.url) out.push(para(link(c.footer.url, c.footer.label), "font-size:9pt"));
    return out.join("");
  }

  function html(d, when) {
    const t = d.tldr, v = d.verdict;
    const headline = t.headline || (v.level === "none" && t.light === "yellow" ? "Not enough to tell" : v.title);
    const [fill, ink] = TONE[t.light] || TONE.grey;
    const out = [
      para(span("Threat", "color:#111111") + span("Cat", "color:#2e7d14"), "font-size:28pt;font-weight:bold;margin:0"),
      para("THREAT INTELLIGENCE REPORT", "font-size:9pt;color:#6b7773;margin:0 0 12pt"),
      table([[cell(
        para(esc(t.badge || t.light.toUpperCase()), `font-size:22pt;font-weight:bold;color:${ink}`) +
        para(esc(headline), "font-size:13pt;font-weight:bold") + para(esc(t.detail || v.detail), "color:#333333"),
        468, `background-color:${fill};border:1.5pt solid ${ink}`)]]),
      para("&nbsp;"),
      facts([["Indicator", subject(d)], ["Type", d.kind], ["Checked", when.toLocaleString()],
        ...(d.ips.length ? [["Resolves to", d.ips.map(defang).join(", ")]] : [])])];
    if (t.rows.length) {
      out.push(heading("At a glance"), table(t.rows.map(r => {
        const [bg, fg] = TONE[r.light];
        return [cell(para(esc(r.source), "font-weight:bold"), 160),
          cell(para(esc(r.light === "grey" ? "NO ANSWER" : r.light.toUpperCase()), `font-weight:bold;color:${fg}`), 80,
            `background-color:${bg}`),
          cell(para(esc(r.why)), 228)];
      })));
    }
    if (d.actions) {
      out.push(heading("What to do"), para(esc(d.actions.lead)),
        ...d.actions.groups.map(g => para(`<b>${esc(g.when)}</b>`) + list(g.steps.map(esc))));
    }
    out.push(heading("Details by source"), ...d.cards.map(details));
    if (d.off.length) out.push(small("Not checked (no key): " + d.off.map(o => o.title).join(", ")));
    out.push(`<hr>`, small("A match is evidence, not proof, and a clean result does not guarantee safety. "
      + "Generated by ThreatCat."));
    return `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body style="font-family:Arial;font-size:10.5pt;color:#1a1a1a">${out.join("")}</body></html>`;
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

  async function upload(d, when, access) {
    const boundary = "threatcat" + crypto.randomUUID();
    const meta = { name: `ThreatCat report - ${subject(d).slice(0, 80)} - ${when.toISOString().slice(0, 10)}`,
      mimeType: "application/vnd.google-apps.document" }; // Drive converts the HTML to a Google Doc
    const body = [`--${boundary}`, "Content-Type: application/json; charset=UTF-8", "", JSON.stringify(meta),
      `--${boundary}`, "Content-Type: text/html; charset=UTF-8", "", html(d, when), `--${boundary}--`, ""].join("\r\n");
    const res = await fetch(UPLOAD, { method: "POST", body,
      headers: { Authorization: "Bearer " + access, "Content-Type": "multipart/related; boundary=" + boundary } });
    if (res.status === 401) token = null;
    if (!res.ok) throw new Error(`Google Drive refused the upload (HTTP ${res.status}).`);
    return (await res.json()).webViewLink;
  }

  // The button and its status line, for one lookup.
  function panel(d) {
    const when = new Date();
    const button = el("button", { type: "button", disabled: true }, "Save report to Google Drive");
    const status = note("");
    const box = el("section", null, el("h2", null, "Report"), button, status);
    if (!["localhost", "127.0.0.1"].includes(location.hostname)) {
      status.textContent = "Saving to Drive only works in the browser on the PC that runs ThreatCat.";
      return box;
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
          const url = await upload(d, when, await signIn(clientId));
          status.replaceChildren("Saved. ", el("a", { href: url, target: "_blank", rel: "noreferrer noopener" }, "Open in Google Drive"));
        } catch (error) {
          status.textContent = error.message;
        }
        button.disabled = false;
      });
    }).catch(() => { status.textContent = "Could not load Google sign-in. Check your connection."; });
    return box;
  }

  return { panel, html };
})();
