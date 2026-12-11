/* Domain Bearings engine: lookups and analysis, no DOM.
   Every reading comes from a third-party public record. Nothing here
   opens a connection to the domain being looked up. */
(function () {
  "use strict";

  const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };
  const DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "k2", "s1", "s2", "dkim", "mail", "fm1", "protonmail", "mxvault", "smtp"];
  const HOST_LIMIT = 150;       // hostnames resolved per report
  const POOL = 8;               // concurrent DNS lookups
  const HOST_WORDS = { live: "Resolves", gone: "Gone", "no-address": "No address", dangling: "Dangling alias", unknown: "Not checked" };
  let demo = false;

  function normalizeDomain(raw) {
    let d = String(raw || "").trim().toLowerCase();
    d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/^[^@/]*@/, "");
    d = d.split(/[/?#]/)[0].replace(/:\d+$/, "").replace(/^\*\./, "").replace(/\.$/, "");
    const label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
    if (d.length > 253 || !new RegExp("^(" + label + "\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$").test(d)) return null;
    return d;
  }

  async function getJSON(url, headers, ms) {
    if (demo) return window.DEMO_DATA.respond(url);
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), ms || 12000);
    try {
      const res = await fetch(url, { headers: headers || {}, signal: ctl.signal, credentials: "omit", referrerPolicy: "no-referrer" });
      if (!res.ok) { const e = new Error("HTTP " + res.status); e.status = res.status; throw e; }
      return await res.json();
    } catch (err) {
      if (err.name === "AbortError") throw new Error("timed out");
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  function why(err) {
    if (err && err.status === 404) return "no record found";
    if (err && err.status === 429) return "rate limited — try again in a minute";
    if (err && err.status) return "the service answered " + err.status;
    if (err && err.message === "timed out") return "the service took too long to answer";
    return "your browser couldn't reach the service (it may be blocked on this network, or not allow browser requests)";
  }

  /* ---------- DNS over HTTPS ---------- */

  const RESOLVERS = [
    (n, t) => getJSON("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(n) + "&type=" + t, { accept: "application/dns-json" }),
    (n, t) => getJSON("https://dns.google/resolve?name=" + encodeURIComponent(n) + "&type=" + t)
  ];

  async function dns(name, type) {
    let lastErr;
    for (const ask of RESOLVERS) {
      try {
        const r = await ask(name, type);
        const want = TYPE[type];
        const all = Array.isArray(r.Answer) ? r.Answer : [];
        return {
          status: r.Status,                       // 0 ok, 3 NXDOMAIN
          validated: r.AD === true,
          records: all.filter((a) => a.type === want).map((a) => clean(a.data, type)),
          cnames: all.filter((a) => a.type === TYPE.CNAME).map((a) => clean(a.data, "CNAME"))
        };
      } catch (err) { lastErr = err; }
    }
    throw lastErr;
  }

  function clean(data, type) {
    let s = String(data);
    if (type === "TXT") {
      const parts = s.match(/"((?:[^"\\]|\\.)*)"/g);
      if (parts) s = parts.map((p) => p.slice(1, -1).replace(/\\(.)/g, "$1")).join("");
    } else if (type !== "CAA" && type !== "SOA") {
      s = s.replace(/\.$/, "");
    }
    return s;
  }

  async function pool(items, size, worker) {
    const out = new Array(items.length);
    let next = 0;
    async function lane() {
      while (next < items.length) {
        const i = next++;
        out[i] = await worker(items[i], i);
      }
    }
    await Promise.all(Array.from({ length: Math.min(size, items.length) }, lane));
    return out;
  }

  /* ---------- bearing N: DNS ---------- */

  async function takeDns(domain) {
    const types = ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"];
    const got = await Promise.all(types.map((t) => dns(domain, t)));
    const out = { exists: got[0].status !== 3, dnssec: got.some((g) => g.validated), records: {}, cname: got[0].cnames };
    types.forEach((t, i) => { out.records[t] = got[i].records; });
    out.records.MX.sort((a, b) => parseInt(a, 10) - parseInt(b, 10));
    return out;
  }

  /* ---------- bearing E: mail defences ---------- */

  async function takeMail(domain, dnsReading) {
    const txtOf = async (name) => (await dns(name, "TXT")).records;
    const base = dnsReading || { records: { TXT: await txtOf(domain), MX: (await dns(domain, "MX")).records } };
    const [dmarcTxt, stsTxt, rptTxt, bimiTxt, dkimHits] = await Promise.all([
      txtOf("_dmarc." + domain), txtOf("_mta-sts." + domain), txtOf("_smtp._tls." + domain), txtOf("default._bimi." + domain),
      pool(DKIM_SELECTORS, POOL, async (sel) => {
        try {
          const recs = await txtOf(sel + "._domainkey." + domain);
          return recs.some((r) => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(r)) ? sel : null;
        } catch (_) { return null; }
      })
    ]);

    const findings = [];
    const add = (level, title, text, record) => findings.push({ level, title, text, record: record || null });

    const mx = base.records.MX;
    const nullMx = mx.length === 1 && /^0\s+\.?$/.test(mx[0]);
    const receives = mx.length > 0 && !nullMx;
    if (nullMx) add("info", "Declares that it accepts no mail", "A null MX record tells senders not to try.", mx[0]);
    else if (!receives) add("info", "No mail servers listed", "The domain has no MX records, so it doesn't receive mail. It can still be impersonated unless SPF and DMARC say otherwise.");
    else add("info", mx.length + " mail server" + (mx.length > 1 ? "s" : "") + " listed", "Incoming mail is handled by " + mx.map((m) => m.replace(/^\d+\s+/, "")).join(", ") + ".");

    const spf = base.records.TXT.filter((t) => /^v=spf1(\s|$)/i.test(t));
    let spfState = "missing";
    if (spf.length === 0) add("bad", "No SPF record", "Nothing tells receivers which servers may send for this domain.");
    else if (spf.length > 1) { spfState = "broken"; add("bad", "More than one SPF record", "Receivers treat multiple SPF records as an error and ignore all of them. Merge them into one.", spf.join("  |  ")); }
    else {
      const all = (spf[0].match(/(^|\s)([+\-~?]?)all(\s|$)/i) || [])[2];
      const redirect = /(^|\s)redirect=/i.test(spf[0]);
      if (all === "-") { spfState = "strict"; add("ok", "SPF rejects other senders", "Ends in -all: servers not listed fail outright.", spf[0]); }
      else if (all === "~") { spfState = "soft"; add("ok", "SPF soft-fails other senders", "Ends in ~all: unlisted servers are marked suspicious rather than rejected. Fine when DMARC is enforcing.", spf[0]); }
      else if (all === "?") { spfState = "weak"; add("warn", "SPF is neutral", "Ends in ?all, which gives receivers no instruction. Use ~all or -all.", spf[0]); }
      else if (all === "+" || (all === "" && /(^|\s)all(\s|$)/i.test(spf[0]))) { spfState = "open"; add("bad", "SPF allows anyone", "Ends in +all, which authorises every server on the internet.", spf[0]); }
      else if (redirect) { spfState = "soft"; add("info", "SPF defers to another domain", "Uses redirect=, so the policy lives in the record it points to.", spf[0]); }
      else { spfState = "weak"; add("warn", "SPF has no closing rule", "Without an all mechanism the result for unlisted servers is neutral.", spf[0]); }
    }

    const dmarc = dmarcTxt.filter((t) => /^v=DMARC1(\s*;|$)/i.test(t));
    let policy = null;
    if (dmarc.length === 0) add("bad", "No DMARC record", "Receivers get no instruction for mail that fails SPF and DKIM, and the owner gets no reports of abuse.");
    else {
      const tag = (k) => { const m = dmarc[0].match(new RegExp("(?:^|;)\\s*" + k + "\\s*=\\s*([^;]+)", "i")); return m ? m[1].trim() : null; };
      policy = (tag("p") || "").toLowerCase();
      const pct = tag("pct");
      if (policy === "reject") add("ok", "DMARC rejects failures", "Mail that fails authentication is refused.", dmarc[0]);
      else if (policy === "quarantine") add("ok", "DMARC quarantines failures", "Mail that fails authentication goes to spam. p=reject is stronger.", dmarc[0]);
      else if (policy === "none") add("warn", "DMARC is monitoring only", "p=none collects reports but still delivers spoofed mail.", dmarc[0]);
      else add("bad", "DMARC record has no valid policy", "The p= tag is missing or unrecognised, so receivers ignore the record.", dmarc[0]);
      if (pct && pct !== "100" && (policy === "reject" || policy === "quarantine")) add("warn", "DMARC applies to " + pct + "% of mail", "The rest is treated under the next weaker policy.");
      if (!tag("rua")) add("info", "No DMARC report address", "Without rua= the owner never sees who is sending as this domain.");
    }

    const dkim = dkimHits.filter(Boolean);
    if (dkim.length) add("ok", "DKIM key published", "Found at selector" + (dkim.length > 1 ? "s " : " ") + dkim.join(", ") + ".");
    else add("info", "No DKIM key at common selectors", "Not conclusive: selector names are arbitrary and only " + DKIM_SELECTORS.length + " common ones were tried.");

    const sts = stsTxt.find((t) => /^v=STSv1/i.test(t));
    if (sts) add("ok", "MTA-STS published", "Sending servers are told to require TLS when delivering here.", sts);
    else if (receives) add("info", "No MTA-STS", "Delivery to this domain can be downgraded to unencrypted by a network attacker.");
    const rpt = rptTxt.find((t) => /^v=TLSRPTv1/i.test(t));
    if (rpt) add("ok", "TLS reporting enabled", "Senders report delivery encryption failures.", rpt);
    const bimi = bimiTxt.find((t) => /^v=BIMI1/i.test(t));
    if (bimi) add("info", "BIMI logo record present", "A brand logo is advertised for supporting inboxes.", bimi);

    let verdict, level;
    const enforcing = policy === "reject" || policy === "quarantine";
    if (enforcing && spfState !== "missing" && spfState !== "broken" && spfState !== "open") { verdict = "Spoofed mail from this domain should be rejected or sent to spam."; level = "ok"; }
    else if (enforcing) { verdict = "DMARC is enforcing, but SPF needs fixing."; level = "warn"; }
    else if (policy === "none") { verdict = "Monitoring only — spoofed mail is still delivered."; level = "warn"; }
    else { verdict = "Open to spoofing — receivers have no policy to enforce."; level = "bad"; }

    return { verdict, level, findings, dkimSelectors: dkim };
  }

  /* ---------- bearing S: hostnames from certificate transparency ---------- */

  async function takeHosts(domain, onProgress) {
    const suffix = "." + domain;
    const seen = new Map();   // host -> latest certificate date
    let wildcard = false;
    const note = (name, date) => {
      let h = String(name || "").trim().toLowerCase().replace(/\.$/, "");
      if (h.startsWith("*.")) { wildcard = true; h = h.slice(2); }
      if (h !== domain && !h.endsWith(suffix)) return;
      if (!/^[a-z0-9._-]+$/.test(h)) return;
      const d = date ? String(date).slice(0, 10) : "";
      if (!seen.has(h) || d > seen.get(h)) seen.set(h, d);
    };

    const sources = [
      { name: "Cert Spotter", run: async () => {
        const rows = await getJSON("https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(domain) + "&include_subdomains=true&expand=dns_names", null, 20000);
        rows.forEach((r) => (r.dns_names || []).forEach((n) => note(n, r.not_before)));
      } },
      { name: "crt.sh", run: async () => {
        const rows = await getJSON("https://crt.sh/?q=" + encodeURIComponent("%." + domain) + "&output=json", null, 25000);
        rows.forEach((r) => String(r.name_value || "").split("\n").concat(r.common_name || "").forEach((n) => note(n, r.not_before)));
      } }
    ];
    const settled = await Promise.allSettled(sources.map((s) => s.run()));
    const used = [], failed = [];
    settled.forEach((s, i) => (s.status === "fulfilled" ? used : failed).push(s.status === "fulfilled" ? sources[i].name : { name: sources[i].name, reason: why(s.reason) }));
    if (!used.length) { const e = new Error("no certificate log source answered"); e.detail = failed; throw e; }

    const names = [...seen.keys()].sort((a, b) => a.split(".").length - b.split(".").length || a.localeCompare(b));
    const checked = names.slice(0, HOST_LIMIT);
    let done = 0;
    const hosts = await pool(checked, POOL, async (host) => {
      const row = { host, latestCert: seen.get(host), status: "unknown", addresses: [], cname: "" };
      try {
        const r = await dns(host, "A");
        row.addresses = r.records;
        row.cname = r.cnames[r.cnames.length - 1] || "";
        if (r.records.length) row.status = "live";
        else if (r.status === 3) row.status = "gone";
        else if (row.cname) row.status = "dangling";
        else {
          const six = await dns(host, "AAAA");
          row.addresses = six.records;
          row.status = six.records.length ? "live" : "no-address";
        }
      } catch (_) { /* leave unknown */ }
      onProgress(++done, checked.length);
      return row;
    });
    return { hosts, total: names.length, checked: checked.length, wildcard, sources: used, failed };
  }

  /* ---------- bearing W: registration ---------- */

  function vcard(entity, field) {
    const rows = (entity && entity.vcardArray && entity.vcardArray[1]) || [];
    const hit = rows.find((r) => r[0] === field);
    return hit ? String(hit[3]) : "";
  }

  async function takeReg(domain, dnsReading) {
    const out = { domain: null, network: [], errors: [] };
    try {
      const r = await getJSON("https://rdap.org/domain/" + encodeURIComponent(domain), { accept: "application/rdap+json" }, 15000);
      const ev = (name) => { const e = (r.events || []).find((x) => x.eventAction === name); return e ? String(e.eventDate).slice(0, 10) : ""; };
      const registrar = (r.entities || []).find((e) => (e.roles || []).includes("registrar"));
      out.domain = {
        registrar: vcard(registrar, "fn") || (registrar && registrar.handle) || "",
        registered: ev("registration"), expires: ev("expiration"), changed: ev("last changed"),
        status: (r.status || []).map(String),
        nameservers: (r.nameservers || []).map((n) => String(n.ldhName || "").toLowerCase()).filter(Boolean),
        dnssec: r.secureDNS ? r.secureDNS.delegationSigned === true : null
      };
    } catch (err) { out.errors.push({ what: "Domain registration", reason: why(err) }); }

    let ips = dnsReading ? dnsReading.records.A : [];
    if (!dnsReading) { try { ips = (await dns(domain, "A")).records; } catch (_) { ips = []; } }
    for (const ip of ips.slice(0, 2)) {
      try {
        const n = await getJSON("https://rdap.org/ip/" + encodeURIComponent(ip), { accept: "application/rdap+json" }, 15000);
        const org = (n.entities || []).map((e) => vcard(e, "fn")).find(Boolean) || "";
        out.network.push({ ip, name: String(n.name || ""), org, country: String(n.country || ""), range: n.startAddress && n.endAddress ? n.startAddress + " – " + n.endAddress : String(n.handle || "") });
      } catch (err) { out.errors.push({ what: "Network for " + ip, reason: why(err) }); }
    }
    if (!out.domain && !out.network.length) { const e = new Error("no registry answered"); e.detail = out.errors.map((x) => ({ name: x.what, reason: x.reason })); throw e; }
    return out;
  }

  function csvCell(v) {
    let s = String(v == null ? "" : v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;             // keep spreadsheets from running it as a formula
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  /* ---------- what changed between two reports of the same domain ---------- */

  function compare(prev, cur) {
    const out = [];
    const push = (area, kind, text) => out.push({ area, kind, text });
    const sets = (a, b, onAdd, onDrop) => {
      const x = new Set(a || []), y = new Set(b || []);
      y.forEach((v) => { if (!x.has(v)) onAdd(v); });
      x.forEach((v) => { if (!y.has(v)) onDrop(v); });
    };
    const A = prev.readings || {}, B = cur.readings || {};

    if (A.dns && B.dns && A.dns.exists && B.dns.exists) {
      ["A", "AAAA", "MX", "NS", "TXT", "CAA"].forEach((t) => sets(A.dns.records[t], B.dns.records[t],
        (v) => push("DNS", "added", t + " " + v), (v) => push("DNS", "removed", t + " " + v)));
      if (A.dns.dnssec !== B.dns.dnssec) push("DNS", "changed", "DNSSEC validation " + (B.dns.dnssec ? "now passes" : "no longer passes"));
    }
    if (A.mail && B.mail) {
      if (A.mail.verdict !== B.mail.verdict) push("Mail", "changed", "Verdict went from \u201c" + A.mail.verdict + "\u201d to \u201c" + B.mail.verdict + "\u201d");
      sets(A.mail.findings.map((f) => f.title), B.mail.findings.map((f) => f.title),
        (v) => push("Mail", "added", v), (v) => push("Mail", "removed", v));
    }
    if (A.hosts && B.hosts) {
      const was = new Map(A.hosts.hosts.map((h) => [h.host, h]));
      const now = new Map(B.hosts.hosts.map((h) => [h.host, h]));
      const complete = !A.hosts.failed.length && !B.hosts.failed.length;
      now.forEach((h, name) => {
        const p = was.get(name);
        if (!p) push("Hostnames", "added", name + " (" + HOST_WORDS[h.status].toLowerCase() + ")");
        else if (p.status !== h.status && p.status !== "unknown" && h.status !== "unknown") push("Hostnames", "changed", name + ": " + HOST_WORDS[p.status] + " \u2192 " + HOST_WORDS[h.status]);
      });
      if (complete) was.forEach((h, name) => { if (!now.has(name)) push("Hostnames", "removed", name); });
    }
    if (A.reg && B.reg && A.reg.domain && B.reg.domain) {
      const x = A.reg.domain, y = B.reg.domain;
      if (x.registrar !== y.registrar) push("Registration", "changed", "Registrar: " + (x.registrar || "unknown") + " \u2192 " + (y.registrar || "unknown"));
      if (x.expires !== y.expires) push("Registration", "changed", "Expiry: " + (x.expires || "unknown") + " \u2192 " + (y.expires || "unknown"));
      sets(x.nameservers, y.nameservers, (v) => push("Registration", "added", "Name server " + v), (v) => push("Registration", "removed", "Name server " + v));
      sets(x.status, y.status, (v) => push("Registration", "added", "Status " + v), (v) => push("Registration", "removed", "Status " + v));
    }
    return out;
  }

  window.Engine = {
    normalizeDomain, csvCell, why, compare, takeDns, takeMail, takeHosts, takeReg,
    HOST_WORDS, HOST_LIMIT, DKIM_SELECTORS,
    setDemo(on) { demo = !!on; }
  };
})();
