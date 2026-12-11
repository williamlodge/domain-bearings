/* Domain Bearings: screens, rendering, export. Lookups live in engine.js, saved reports in store.js. */
(function () {
  "use strict";
  const E = window.Engine, Store = window.Store;
  const BEARING = { dns: 0, mail: 90, hosts: 180, reg: 270 };
  const ORDER = ["dns", "mail", "hosts", "reg"];
  const TITLES = { dns: ["N", "DNS records"], mail: ["E", "Mail defences"], hosts: ["S", "Hostnames"], reg: ["W", "Registration"] };
  const $ = (id) => document.getElementById(id);
  let runId = 0;

  function el(tag, attrs, ...kids) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v == null) continue;
      if (k === "class") node.className = v;
      else if (k === "onclick") node.addEventListener("click", v);
      else node.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }

  const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

  /* ---------- report panels ---------- */

  function panel(mod) {
    const [pt, title] = TITLES[mod];
    const chip = el("span", { class: "chip wait" }, "Reading");
    const body = el("div", { class: "panel-body" }, el("p", { class: "panel-note" }, "Waiting for the record…"));
    const node = el("section", { class: "panel" + (mod === "hosts" || mod === "reg" ? " wide" : ""), "data-mod": mod, "aria-label": title },
      el("header", { class: "panel-head" }, el("span", { class: "pt", "aria-hidden": "true" }, pt), el("h3", {}, title), chip), body);
    return { node, body, setChip(text, level) { chip.className = "chip" + (level ? " " + level : ""); chip.textContent = text; } };
  }

  /* `stored` is what a report keeps for a failed bearing: a sentence, or a list of {name, reason} */
  function errorBlock(stored) {
    const box = el("div", { class: "panel-error" }, el("b", {}, "No reading. "));
    if (Array.isArray(stored)) stored.forEach((d) => box.append(el("div", {}, d.name + ": " + d.reason + ".")));
    else box.append(stored + ".");
    return box;
  }

  function kv(rows) {
    const dl = el("dl", { class: "kv" });
    rows.forEach(([k, vals]) => {
      const list = (Array.isArray(vals) ? vals : [vals]).filter((v) => v !== "" && v != null);
      dl.append(el("dt", {}, k), el("dd", {}, list.length ? list.map((v) => el("div", {}, v)) : el("span", { class: "none" }, "none")));
    });
    return dl;
  }

  function renderDns(p, d) {
    if (!d.exists) { p.setChip("Not found", "bad"); p.body.replaceChildren(el("p", {}, "The resolver says this domain does not exist (NXDOMAIN). Check the spelling.")); return; }
    const r = d.records;
    p.setChip(d.dnssec ? "DNSSEC validated" : "No DNSSEC", d.dnssec ? "ok" : "");
    p.body.replaceChildren(kv([
      ["A", r.A], ["AAAA", r.AAAA], ["CNAME", d.cname], ["MX", r.MX], ["NS", r.NS], ["CAA", r.CAA], ["SOA", r.SOA], ["TXT", r.TXT]
    ].filter(([k, v]) => k !== "CNAME" || v.length)),
      el("p", { class: "panel-note", style: "margin-top:.9rem" }, r.CAA.length ? "CAA limits which certificate authorities may issue for this domain." : "No CAA record: any certificate authority may issue for this domain."));
  }

  function renderMail(p, m) {
    p.setChip(m.level === "ok" ? "Protected" : m.level === "warn" ? "Partial" : "Exposed", m.level);
    const list = el("ul", { class: "findings" });
    const label = { ok: "Good", warn: "Weak", bad: "Gap", info: "Note" };
    m.findings.forEach((f) => list.append(el("li", {},
      el("span", { class: "chip " + (f.level === "info" ? "" : f.level) }, label[f.level]),
      el("div", {}, el("b", {}, f.title), el("span", { class: "why" }, f.text), f.record ? el("code", {}, f.record) : null))));
    p.body.replaceChildren(el("p", { class: "verdict" }, m.verdict), list);
  }

  function renderHosts(p, h) {
    const count = (s) => h.hosts.filter((x) => x.status === s).length;
    const live = count("live"), gone = count("gone") + count("no-address"), dangling = count("dangling");
    p.setChip(h.total + " found", dangling ? "warn" : "");
    const kids = [];
    if (h.failed.length) kids.push(el("p", { class: "panel-note" }, h.failed.map((f) => f.name + " gave no reading (" + f.reason + ")").join("; ") + ". Results below are from " + h.sources.join(" and ") + " only."));
    kids.push(el("div", { class: "tallies" },
      el("div", {}, el("b", {}, h.total), el("span", {}, "in certificate logs")),
      el("div", {}, el("b", {}, live), el("span", {}, "resolve today")),
      el("div", {}, el("b", {}, gone), el("span", {}, "no longer resolve")),
      el("div", {}, el("b", {}, dangling), el("span", {}, "dangling aliases"))));
    if (dangling) kids.push(el("p", { class: "panel-error" }, el("b", {}, "Check the dangling aliases. "), "They point at another service's name that has no address. If that service lets someone else claim the name, they can serve content on this hostname."));
    if (h.wildcard) kids.push(el("p", { class: "panel-note" }, "A wildcard certificate exists, so more hostnames may be in use than the logs can show."));
    if (h.total > h.checked) kids.push(el("p", { class: "panel-note" }, "Showing the first " + h.checked + " of " + h.total + ". The CSV has the same " + h.checked + "."));
    if (!h.hosts.length) kids.push(el("p", {}, "No hostnames for this domain appear in the certificate logs."));
    else {
      const words = E.HOST_WORDS;
      const tone = { live: "ok", dangling: "warn", gone: "", "no-address": "", unknown: "" };
      const tbody = el("tbody");
      h.hosts.forEach((x) => tbody.append(el("tr", {},
        el("td", {}, x.host), el("td", {}, el("span", { class: "chip " + tone[x.status] }, words[x.status])),
        el("td", {}, x.addresses.length ? x.addresses.join(", ") : el("span", { class: "dim" }, "—")),
        el("td", {}, x.cname || el("span", { class: "dim" }, "—")),
        el("td", { class: "dim" }, x.latestCert || "—"))));
      kids.push(el("div", { class: "table-scroll" }, el("table", { class: "hosts" },
        el("thead", {}, el("tr", {}, ["Hostname", "Today", "Address", "Alias of", "Latest certificate"].map((t) => el("th", { scope: "col" }, t)))), tbody)));
    }
    p.body.replaceChildren(...kids);
  }

  function renderReg(p, g) {
    const left = el("div", {}), right = el("div", {});
    let chip = ["Read", ""];
    if (g.domain) {
      const d = g.domain;
      let expiry = d.expires;
      if (d.expires) {
        const days = Math.round((new Date(d.expires) - new Date()) / 864e5);
        if (days < 0) { expiry += " (expired " + -days + " days ago)"; chip = ["Expired", "bad"]; }
        else { expiry += " (in " + days + " days)"; if (days <= 30) chip = ["Expires soon", "warn"]; }
      }
      const locked = d.status.some((s) => /transfer prohibited/i.test(s));
      left.append(el("h4", {}, "Domain"), kv([["Registrar", d.registrar], ["Registered", d.registered], ["Expires", expiry], ["Changed", d.changed],
        ["Status", d.status], ["Name servers", d.nameservers], ["DNSSEC", d.dnssec == null ? "" : d.dnssec ? "signed at the registry" : "not signed at the registry"]]),
        el("p", { class: "panel-note", style: "margin-top:.9rem" }, locked ? "Transfer lock is on: the domain can't be moved to another registrar without unlocking it first." : "No transfer lock in the registry status. A lock makes hijacking by unauthorised transfer harder."));
    }
    if (g.network.length) {
      right.append(el("h4", {}, "Hosted on"));
      g.network.forEach((n) => right.append(kv([["Address", n.ip], ["Network", [n.name, n.org].filter(Boolean)], ["Country", n.country], ["Range", n.range]])));
    }
    g.errors.forEach((e) => (g.domain ? right : left).append(el("p", { class: "panel-note", style: "margin-top:.9rem" }, e.what + ": " + e.reason + ".")));
    p.setChip(chip[0], chip[1]);
    p.body.replaceChildren(el("div", { class: "split" }, left.childNodes.length ? left : null, right.childNodes.length ? right : null));
  }

  const RENDER = { dns: renderDns, mail: renderMail, hosts: renderHosts, reg: renderReg };

  function fill(p, report, mod) {
    if (report.readings[mod]) RENDER[mod](p, report.readings[mod]);
    else if (report.errors[mod]) { p.setChip("No reading", "bad"); p.body.replaceChildren(errorBlock(report.errors[mod])); }
    else if ((report.skipped || []).includes(mod)) { p.setChip("Skipped", ""); p.body.replaceChildren(el("p", { class: "panel-note" }, "Skipped because the domain does not exist.")); }
  }

  function changesBlock(prev, cur) {
    const diff = E.compare(prev, cur);
    const box = el("section", { class: "changes", "aria-label": "Changes since the previous report" },
      el("h3", {}, diff.length ? diff.length + " change" + (diff.length > 1 ? "s" : "") + " since " + when(prev.generatedAt) : "No changes since " + when(prev.generatedAt)));
    if (!diff.length) { box.append(el("p", { class: "panel-note" }, "Every reading matches the previous saved report for this domain.")); return box; }
    const words = { added: "New", removed: "Gone", changed: "Changed" };
    const tone = { added: "ok", removed: "bad", changed: "warn" };
    const list = el("ul", { class: "change-list" });
    diff.slice(0, 60).forEach((d) => list.append(el("li", {}, el("span", { class: "chip " + tone[d.kind] }, words[d.kind]), el("span", { class: "change-area" }, d.area), el("span", { class: "change-text" }, d.text))));
    box.append(list);
    if (diff.length > 60) box.append(el("p", { class: "panel-note" }, "Showing the first 60 of " + diff.length + "."));
    return box;
  }

  /* ---------- export ---------- */

  function download(name, type, text) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = el("a", { href: url, download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const exportJson = (r) => download(r.domain + "-bearings.json", "application/json", JSON.stringify(r, null, 2));
  function exportCsv(r) {
    const rows = [["hostname", "status", "addresses", "alias_of", "latest_certificate"]]
      .concat(r.readings.hosts.hosts.map((h) => [h.host, h.status, h.addresses.join(" "), h.cname, h.latestCert]));
    download(r.domain + "-hostnames.csv", "text/csv", rows.map((row) => row.map(E.csvCell).join(",")).join("\r\n") + "\r\n");
  }

  function actions(report, done, saved) {
    const hasHosts = !!(report.readings.hosts && report.readings.hosts.hosts.length);
    return el("div", { class: "report-actions" },
      el("button", { type: "button", "data-act": "json", disabled: !done, onclick: () => exportJson(report) }, "Download JSON"),
      el("button", { type: "button", "data-act": "csv", disabled: !(done && hasHosts), onclick: () => exportCsv(report) }, "Hostnames as CSV"),
      el("button", { type: "button", "data-act": "print", disabled: !done, onclick: () => window.print() }, "Print or save PDF"),
      saved ? el("button", { type: "button", "data-act": "rerun", onclick: () => { $("domain").value = report.domain; location.hash = "#/"; start(false); } }, "Take new bearings") : null,
      saved ? el("button", { type: "button", class: "danger", "data-act": "delete", onclick: () => { if (confirm("Delete this saved report for " + report.domain + "?")) { Store.remove(report.id); location.hash = "#/reports"; } } }, "Delete") : null);
  }

  /* Builds the whole report into `host`. Returns the panel handles so a live run can fill them in. */
  function mountReport(host, report, opts) {
    const panels = {};
    const head = el("div", { class: "report-head" },
      el("div", {},
        el("p", { class: "eyebrow" }, opts.saved ? "Saved report" : "Report"),
        el("h2", { tabindex: "-1", class: "report-title" }, report.domain, report.sample ? el("span", { class: "sample-flag" }, "Sample data") : null),
        el("p", { class: "report-meta" }, "Taken " + when(report.generatedAt) + " from public records. Nothing was sent to " + report.domain + ".")),
      el("div", { class: "actions-slot" }, actions(report, opts.done, opts.saved)));
    const status = el("p", { class: "status-line", role: "status", "aria-live": "polite" });
    const changes = el("div", { class: "changes-slot" });
    const grid = el("div", { class: "panels" }, report.mods.map((m) => (panels[m] = panel(m)).node));
    host.replaceChildren(head, status, changes, grid);
    if (opts.done) report.mods.forEach((m) => fill(panels[m], report, m));
    if (opts.prev) changes.replaceChildren(changesBlock(opts.prev, report));
    return { panels, status, changes, head };
  }

  /* ---------- compass ---------- */

  function point(mod, state) {
    const g = document.querySelector('.rose-point[data-mod="' + mod + '"]');
    if (!g) return;
    g.classList.remove("is-active", "is-done", "is-off");
    if (state) g.classList.add("is-" + state);
    if (state === "active") document.documentElement.style.setProperty("--needle", BEARING[mod] + "deg");
  }

  /* ---------- a live run ---------- */

  async function run(domain, mods, sample) {
    const me = ++runId;
    const live = () => me === runId;
    E.setDemo(sample);
    const now = new Date().toISOString();
    const report = { id: domain + "@" + now, tool: "OSINT Compass · Domain Bearings", domain, generatedAt: now, sample, mods, readings: {}, errors: {}, skipped: [] };

    $("rose").classList.remove("is-idle");
    ORDER.forEach((m) => point(m, mods.includes(m) ? null : "off"));
    const host = $("live-report");
    host.hidden = false;
    const ui = mountReport(host, report, { done: false, saved: false });
    ui.status.textContent = "Taking " + mods.length + " bearing" + (mods.length > 1 ? "s" : "") + " on " + domain + "…";
    $("run").disabled = true; $("run").textContent = "Reading…";
    host.closest(".report").scrollIntoView({ block: "start" });
    host.querySelector(".report-title").focus({ preventScroll: true });

    const step = async (mod, task) => {
      if (!mods.includes(mod)) return null;
      point(mod, "active");
      try {
        const reading = await task();
        if (!live()) return null;
        report.readings[mod] = reading;
        return reading;
      } catch (err) {
        if (live()) report.errors[mod] = err.detail || E.why(err);
        return null;
      } finally { if (live()) { fill(ui.panels[mod], report, mod); point(mod, "done"); } }
    };

    const d = await step("dns", () => E.takeDns(domain));
    if (d && !d.exists) {
      report.skipped = mods.filter((m) => m !== "dns");
      report.skipped.forEach((m) => { fill(ui.panels[m], report, m); point(m, "off"); });
    } else {
      await step("mail", () => E.takeMail(domain, d));
      await step("hosts", () => E.takeHosts(domain, (n, of) => { if (live()) ui.status.textContent = "Checking which hostnames still resolve… " + n + " of " + of; }));
      await step("reg", () => E.takeReg(domain, d));
    }
    if (!live()) return;

    const failed = Object.keys(report.errors).length;
    const gotSomething = Object.keys(report.readings).length > 0;
    let note = failed ? "Finished. " + failed + " of " + mods.length + " bearings could not be read — see the panels." : "Finished. All " + mods.length + " bearing" + (mods.length > 1 ? "s" : "") + " read.";
    if (!sample && gotSomething) {
      const prev = Store.previous(domain, now);
      if (prev) ui.changes.replaceChildren(changesBlock(prev, report));
      note += Store.save(report) && Store.isPersistent() ? " Saved to Reports in this browser." : " This browser is not keeping saved reports, so download it if you need it.";
      refreshCount();
    }
    ui.status.textContent = note;
    ui.head.querySelector(".actions-slot").replaceChildren(actions(report, true, false));
    $("run").disabled = false; $("run").textContent = "Take bearings";
    document.documentElement.style.setProperty("--needle", "0deg");
  }

  function start(sample) {
    const errBox = $("domain-error");
    const mods = ORDER.filter((m) => document.querySelector('input[name="mod"][value="' + m + '"]').checked);
    const domain = sample ? window.DEMO_DATA.domain : E.normalizeDomain($("domain").value);
    errBox.hidden = true; $("domain").removeAttribute("aria-invalid");
    if (!domain) {
      errBox.textContent = $("domain").value.trim() ? "That doesn't look like a domain. Enter a name like example.com." : "Enter a domain to look up.";
      errBox.hidden = false; $("domain").setAttribute("aria-invalid", "true"); $("domain").focus();
      return;
    }
    if (!mods.length) { errBox.textContent = "Choose at least one bearing to take."; errBox.hidden = false; return; }
    if (!sample) $("domain").value = domain;
    run(domain, mods, sample);
  }

  /* ---------- saved reports ---------- */

  function summaryChips(r) {
    const out = [];
    const R = r.readings;
    if (R.dns && !R.dns.exists) out.push(el("span", { class: "chip bad" }, "Domain not found"));
    if (R.mail) out.push(el("span", { class: "chip " + R.mail.level }, "Mail " + (R.mail.level === "ok" ? "protected" : R.mail.level === "warn" ? "partial" : "exposed")));
    if (R.hosts) {
      out.push(el("span", { class: "chip" }, R.hosts.total + " hostname" + (R.hosts.total === 1 ? "" : "s")));
      const dangling = R.hosts.hosts.filter((h) => h.status === "dangling").length;
      if (dangling) out.push(el("span", { class: "chip warn" }, dangling + " dangling"));
    }
    if (R.reg && R.reg.domain && R.reg.domain.expires) out.push(el("span", { class: "chip" }, "Expires " + R.reg.domain.expires));
    const failed = Object.keys(r.errors || {}).length;
    if (failed) out.push(el("span", { class: "chip bad" }, failed + " not read"));
    return out;
  }

  function showReports() {
    const list = Store.all();
    const box = $("reports-list");
    $("reports-clear").hidden = !list.length;
    $("reports-note").textContent = Store.isPersistent()
      ? "Kept in this browser only. Nothing is uploaded, and clearing site data removes them."
      : "This browser is blocking site storage, so reports last only until you close the tab.";
    if (!list.length) {
      box.replaceChildren(el("div", { class: "empty" }, el("p", {}, "No saved reports yet."), el("p", { class: "panel-note" }, "Take bearings on a domain and the report is kept here, so the next run can show what changed."), el("a", { class: "button", href: "#/" }, "Look up a domain")));
      return;
    }
    box.replaceChildren(el("ul", { class: "report-rows" }, list.map((r) => el("li", {},
      el("a", { class: "row-main", href: "#/report/" + encodeURIComponent(r.id) }, el("b", {}, r.domain), el("span", { class: "row-date" }, when(r.generatedAt))),
      el("div", { class: "row-chips" }, summaryChips(r)),
      el("button", { type: "button", class: "row-del", "aria-label": "Delete report for " + r.domain + " from " + when(r.generatedAt), onclick: () => { Store.remove(r.id); refreshCount(); showReports(); } }, "Delete")))));
  }

  function showSaved(id) {
    const r = Store.get(id);
    const host = $("saved-report");
    if (!r) { host.replaceChildren(el("div", { class: "empty" }, el("p", {}, "That report isn't saved in this browser any more."), el("a", { class: "button", href: "#/reports" }, "Back to reports"))); return; }
    const ui = mountReport(host, r, { done: true, saved: true, prev: Store.previous(r.domain, r.generatedAt) });
    const failed = Object.keys(r.errors || {}).length;
    ui.status.textContent = failed ? failed + " of " + r.mods.length + " bearings could not be read when this was taken." : "";
  }

  function refreshCount() {
    const n = Store.all().length;
    $("reports-count").textContent = n ? String(n) : "";
    $("reports-count").hidden = !n;
  }

  /* ---------- views ---------- */

  function route() {
    const hash = location.hash.replace(/^#\/?/, "");
    const [name, arg] = hash.split("/");
    const view = name === "reports" ? "reports" : name === "report" ? "saved" : name === "sources" ? "sources" : "lookup";
    document.querySelectorAll("[data-view]").forEach((v) => { v.hidden = v.dataset.view !== view; });
    document.querySelectorAll(".tabs a").forEach((a) => {
      const on = a.dataset.tab === (view === "saved" ? "reports" : view);
      if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    refreshCount();
    if (view === "reports") showReports();
    if (view === "saved") showSaved(decodeURIComponent(arg || ""));
    document.title = ({ lookup: "Domain Bearings", reports: "Reports · Domain Bearings", saved: "Report · Domain Bearings", sources: "Sources · Domain Bearings" })[view] + " | OSINT Compass";
    if (route.ready) {
      window.scrollTo(0, 0);
      const heading = document.querySelector('[data-view="' + view + '"] h1, [data-view="' + view + '"] h2');
      if (heading) { heading.setAttribute("tabindex", "-1"); heading.focus({ preventScroll: true }); }
    }
    route.ready = true;
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("year").textContent = new Date().getFullYear();
    $("rose").classList.add("is-idle");
    $("recon").addEventListener("submit", (e) => { e.preventDefault(); start(false); });
    $("sample").addEventListener("click", () => start(true));
    $("reports-clear").addEventListener("click", () => { if (confirm("Delete every saved report in this browser?")) { Store.clear(); refreshCount(); showReports(); } });
    window.addEventListener("hashchange", route);
    const preset = E.normalizeDomain(new URLSearchParams(location.search).get("d"));
    if (preset) $("domain").value = preset;
    refreshCount();
    route();
    if ("serviceWorker" in navigator && /^https?:$/.test(location.protocol)) navigator.serviceWorker.register("sw.js").catch(() => {});
  });
})();
