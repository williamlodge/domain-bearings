/* Sample report data. Used only when a visitor clicks "Load a sample report".
   The domain is fictional (.example is reserved) and every value is made up.
   Responses are shaped exactly like the real services' so the sample runs
   through the same parsing code as a live lookup. */
(function () {
  "use strict";
  const D = "harbourline.example";
  const T = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

  const zone = {
    [D]: {
      A: ["203.0.113.24"], AAAA: ["2001:db8:41::24"],
      MX: ["10 mx1.mailhaven.example.", "20 mx2.mailhaven.example."],
      NS: ["ns1.dnsquay.example.", "ns2.dnsquay.example."],
      TXT: ['"v=spf1 include:_spf.mailhaven.example ~all"', '"site-verification=4f1c9a0be27d"'],
      CAA: ['0 issue "letsencrypt.org"'],
      SOA: ["ns1.dnsquay.example. hostmaster.harbourline.example. 2026120401 7200 3600 1209600 3600"]
    },
    ["_dmarc." + D]: { TXT: ['"v=DMARC1; p=none; rua=mailto:dmarc@harbourline.example"'] },
    ["selector1._domainkey." + D]: { TXT: ['"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"'] },
    ["www." + D]: { A: ["203.0.113.24"] },
    ["app." + D]: { A: ["203.0.113.80", "203.0.113.81"] },
    ["api." + D]: { A: ["203.0.113.80"] },
    ["status." + D]: { CNAME: "harbourline.statusdock.example.", A: ["198.51.100.7"] },
    ["shop." + D]: { CNAME: "harbourline-store.cartwharf.example." },          // alias with no address
    ["mail." + D]: { A: ["203.0.113.25"] },
    ["staging." + D]: { A: ["203.0.113.140"] },
    ["vpn." + D]: { A: ["203.0.113.9"] }
    // old.harbourline.example and beta.harbourline.example are absent: NXDOMAIN
  };

  const certs = [
    { not_before: "2026-11-02T08:14:00Z", dns_names: [D, "www." + D] },
    { not_before: "2026-10-19T11:02:00Z", dns_names: ["app." + D, "api." + D] },
    { not_before: "2026-09-30T06:40:00Z", dns_names: ["status." + D] },
    { not_before: "2026-08-12T15:21:00Z", dns_names: ["mail." + D, "vpn." + D] },
    { not_before: "2026-06-03T09:55:00Z", dns_names: ["staging." + D] },
    { not_before: "2025-03-18T13:07:00Z", dns_names: ["shop." + D] },
    { not_before: "2024-01-09T10:30:00Z", dns_names: ["beta." + D] },
    { not_before: "2022-05-27T17:45:00Z", dns_names: ["old." + D] }
  ];

  function dnsAnswer(name, type) {
    const node = zone[name];
    if (!node) return { Status: name.endsWith("._domainkey." + D) || name.startsWith("_") || name.startsWith("default._bimi") ? 0 : 3, AD: false };
    const answer = [];
    if (node.CNAME && type !== "CNAME") answer.push({ name, type: T.CNAME, TTL: 300, data: node.CNAME });
    (type === "CNAME" ? [node.CNAME].filter(Boolean) : node[type] || []).forEach((data) => answer.push({ name, type: T[type], TTL: 300, data }));
    return { Status: 0, AD: false, Answer: answer };
  }

  function respond(url) {
    const u = new URL(url);
    let body;
    if (u.hostname === "cloudflare-dns.com" || u.hostname === "dns.google") {
      body = dnsAnswer(u.searchParams.get("name"), u.searchParams.get("type"));
    } else if (u.hostname === "api.certspotter.com") {
      body = certs;
    } else if (u.hostname === "crt.sh") {
      body = certs.map((c) => ({ common_name: c.dns_names[0], name_value: c.dns_names.join("\n"), not_before: c.not_before.slice(0, 19) }));
    } else if (u.hostname === "rdap.org" && u.pathname.startsWith("/domain/")) {
      body = {
        ldhName: D,
        status: ["client transfer prohibited", "client update prohibited"],
        events: [
          { eventAction: "registration", eventDate: "2014-03-11T16:20:05Z" },
          { eventAction: "expiration", eventDate: "2027-03-11T16:20:05Z" },
          { eventAction: "last changed", eventDate: "2026-02-20T09:12:44Z" }
        ],
        entities: [{ roles: ["registrar"], handle: "9999", vcardArray: ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Quayside Names Ltd."]]] }],
        nameservers: [{ ldhName: "NS1.DNSQUAY.EXAMPLE" }, { ldhName: "NS2.DNSQUAY.EXAMPLE" }],
        secureDNS: { delegationSigned: false }
      };
    } else if (u.hostname === "rdap.org" && u.pathname.startsWith("/ip/")) {
      body = {
        handle: "NET-203-0-113-0-1", name: "TIDEWATER-HOSTING", country: "NL",
        startAddress: "203.0.113.0", endAddress: "203.0.113.255",
        entities: [{ roles: ["registrant"], vcardArray: ["vcard", [["fn", {}, "text", "Tidewater Hosting B.V."]]] }]
      };
    } else {
      return Promise.reject(new Error("no sample for " + u.hostname));
    }
    return new Promise((resolve) => setTimeout(() => resolve(body), 90 + Math.random() * 160));
  }

  window.DEMO_DATA = { domain: D, respond };
})();
