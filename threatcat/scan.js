// The private urlscan.io scan button. Nothing is submitted until it is pressed; links that could act on an account need a second press.
const Scan = (() => {
  const headers = { "X-Threatcat": "1" };
  const pause = ms => new Promise(done => setTimeout(done, ms));

  async function ask(url, options) {
    const res = await fetch(url, { headers, ...options });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);
    return data;
  }

  // Add the finished scan to the lookup: a bad result raises the light, a clean one never turns it green.
  function merge(d, card) {
    const t = d.tldr, level = card.flag?.level;
    // a scan that never loaded the page says nothing either way
    t.rows.unshift({ light: card.failed ? "grey" : { bad: "red", warn: "yellow" }[level] || "green", source: card.title,
      why: card.failed || card.flag?.title || "Nothing flagged" });
    if (level === "bad") Object.assign(t, { light: "red", headline: card.flag.title, detail: card.flag.detail });
    else if (level === "warn" && t.light === "green") Object.assign(t, { light: "yellow", headline: card.flag.title, detail: card.flag.detail });
    if (card.actions && !d.actions) d.actions = card.actions;
    d.cards.unshift(card);
    d.scanned = true;
  }

  // full size over the page; click or Esc closes it
  function enlarge(src) {
    const box = el("dialog", { className: "zoom", title: "Click or press Esc to close" },
      el("img", { src, alt: "Screenshot of the scanned page, full size" }));
    box.addEventListener("click", () => box.close());
    box.addEventListener("close", () => box.remove());
    document.body.append(box);
    box.showModal();
  }

  function picture(id) {
    const box = el("div", null, note("Loading screenshot…"));
    fetch("/api/screenshot?id=" + encodeURIComponent(id), { headers }).then(async res => {
      if (!res.ok) throw new Error();
      const src = URL.createObjectURL(await res.blob());
      box.replaceChildren(el("button", { type: "button", className: "shot", title: "View full size",
        onclick: () => enlarge(src) }, el("img", { src, alt: "Screenshot of the scanned page" })));
    }).catch(() => box.replaceChildren(note("urlscan.io has no screenshot for this scan.")));
    return box;
  }

  // True if merely visiting the link might do something on your behalf: sign you in, unsubscribe, accept an invite.
  function actsOnVisit(value) {
    const link = value.replace(/^[a-z]+:\/\//i, "");
    const slash = link.search(/[/?#]/);
    const host = slash < 0 ? link : link.slice(0, slash), rest = slash < 0 ? "" : link.slice(slash);
    return host.includes("@") || /[?#]./.test(rest)
      || /reset|unsubscribe|opt-?out|verify|confirm|activate|invite|magic|token/i.test(rest)
      || /[A-Za-z0-9_-]{24,}/.test(rest); // a long code in the path
  }

  function panel(d) {
    if (d.scanned) return card("Private scan", note("Done. The result is below and in the TL;DR."));
    const button = el("button", { type: "button" }, "Scan privately with urlscan.io");
    const status = note("Visits the page from urlscan.io's servers and takes about 30 seconds. Only you can see the result.");
    let warned = false;
    button.addEventListener("click", async () => {
      if (!warned && actsOnVisit(d.value)) {
        warned = true;
        button.textContent = "Scan anyway";
        status.className = "warning";
        status.textContent = "This link carries a code or an action. Visiting it could sign in, reset or unsubscribe " +
          "whoever it was sent to. If that is you, do not scan it.";
        return;
      }
      button.disabled = true;
      status.className = "dim";
      status.textContent = "Submitting…";
      try {
        const { id } = await ask("/api/scan", { method: "POST", body: JSON.stringify({ url: d.value }) });
        status.textContent = "Scanning. This usually takes 30 seconds or more…";
        for (let tries = 0; tries < 30; tries++) {
          await pause(tries ? 5000 : 10000);
          if (!button.isConnected) return; // a new search replaced this result
          const { card: found } = await ask("/api/scan?id=" + encodeURIComponent(id));
          if (!found) continue;
          if (!button.isConnected) return;
          merge(d, found);
          out.replaceChildren(...render(d));
          return;
        }
        throw new Error("The scan is taking too long. Look for it on urlscan.io later.");
      } catch (error) {
        status.textContent = error.message;
        button.disabled = false;
      }
    });
    return el("section", null, el("h2", null, "Private scan"), button, status);
  }

  return { panel, picture };
})();
