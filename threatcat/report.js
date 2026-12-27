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
  const list = rows => rows.length ? `<ul>${rows.map(r => `<li>${r}</li>`).join("")}</ul>` : "";
  const table = rows => rows.length ? `<table border="1" cellpadding="4" style="border-collapse:collapse">${
    rows.map(([k, v]) => `<tr><td><b>${esc(k)}</b></td><td>${esc(v)}</td></tr>`).join("")}</table>` : "";

  // an actor's name is not an indicator, so it is left as written
  const subject = d => d.kind === "actor" ? d.value : defang(d.value);

  function html(d, when) {
    const t = d.tldr, v = d.verdict;
    const headline = t.headline || (v.level === "none" && t.light === "yellow" ? "Not enough to tell" : v.title);
    const out = [`<h1>ThreatCat report: ${esc(subject(d))}</h1>`,
      `<p>${esc(when.toLocaleString())} · type: ${esc(d.kind)}</p>`,
      `<h2>TL;DR: ${esc(t.badge || t.light.toUpperCase())}</h2>`,
      `<p><b>${esc(headline)}</b><br>${esc(t.detail || v.detail)}</p>`,
      list(t.rows.map(r => `<b>${esc(r.light.toUpperCase())}</b> ${esc(r.source)}: ${esc(r.why)}`))];
    if (d.actions) {
      out.push("<h2>What to do</h2>", `<p>${esc(d.actions.lead)}</p>`,
        ...d.actions.groups.map(g => `<h3>${esc(g.when)}</h3>` + list(g.steps.map(esc))));
    }
    for (const c of d.cards) {
      out.push(`<h2>${esc(c.title)}</h2>`);
      if (!c.ok) out.push(`<p>Unavailable: ${esc(c.error)}</p>`);
      else {
        out.push(table(c.facts),
          ...c.chips.map(g => `<p><b>${esc(g.label)}:</b> ${esc(g.items.join(", "))}</p>`),
          list(c.items.map(i => link(i.url, i.text) + (i.sub ? ` <i>${esc(i.sub)}</i>` : ""))),
          c.note ? `<p>${esc(c.note)}</p>` : "");
      }
      if (c.footer.url) out.push(`<p>${link(c.footer.url, c.footer.label)}</p>`);
    }
    if (d.ips.length) out.push("<h2>DNS</h2>", list(d.ips.map(ip => esc(defang(ip)))));
    if (d.off.length) out.push(`<p>Not checked (no key): ${esc(d.off.map(o => o.title).join(", "))}</p>`);
    out.push("<p><i>A match is evidence, not proof, and a clean result does not guarantee safety.</i></p>");
    return `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body>${out.join("")}</body></html>`;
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
