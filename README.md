# Domain Bearings

A standalone web app for passive domain reconnaissance, and a working preview of one module of
the larger **OSINT Compass** app. It maps a domain from public records in the browser, keeps the
reports, and shows what changed between runs. No backend, no build step, no API keys.

![Look-up screen](docs/lookup.png)

## What it does

- **Four bearings on a domain**
  - **N · DNS**: A, AAAA, MX, NS, TXT, CAA, SOA and DNSSEC validation
  - **E · Mail defences**: SPF, DMARC, DKIM (common selectors), MTA-STS, TLS-RPT, BIMI, with a plain verdict on spoofing
  - **S · Hostnames**: subdomains from certificate logs, each checked for whether it still resolves; dangling aliases flagged
  - **W · Registration**: registrar, dates, status codes, name servers, hosting network
- **Saved reports**: every completed look-up is kept in the browser (up to 40).
- **Change tracking**: run a domain again and the report lists what is new, gone or changed since last time.
- **Export**: JSON, hostnames as CSV, print or save as PDF.
- **Installable**: works as an installed app from Chrome or Edge, and the shell and saved reports open offline.
- **Sample report**: fictional data for demos, never saved.

It never connects to the domain being looked up, scans ports, guesses hostnames, scrapes search
engines or collects email addresses.

![A report](docs/report.png)
![Saved reports](docs/reports.png)

## Run it

```
python3 -m http.server 8080
```

Then open http://localhost:8080. Opening `index.html` directly also works, without the offline
and install features.

## Deploy

It is a folder of static files. Copy everything except `tests/` and `docs/` to any HTTPS host or
subfolder; all paths are relative. `?d=example.com` pre-fills the form.

If the host sends a Content-Security-Policy, `connect-src` must allow
`cloudflare-dns.com dns.google api.certspotter.com crt.sh rdap.org`, and fonts load from
`fonts.googleapis.com` and `fonts.gstatic.com`.

## How it is put together

| File | Role |
|---|---|
| `assets/engine.js` | Look-ups, analysis and the report diff. No DOM, so it can move into the larger app as is |
| `assets/store.js` | Saved reports (localStorage) |
| `assets/app.js` | Screens, rendering, export |
| `assets/demo-data.js` | Fictional data behind the sample report |
| `sw.js`, `manifest.webmanifest` | Offline shell and install metadata |
| `tests/check.js` | Browser tests (Playwright) |

Sources: DNS-over-HTTPS (Cloudflare, Google fallback), Cert Spotter and crt.sh, RDAP via rdap.org.

## Test

```
node tests/check.js
```

39 checks: the sample report, a mocked live look-up (resolver fallback, one certificate source
down, a hostile TXT record), saving, re-running with changes, deleting, offline reload, a total
outage, and a phone layout. Screenshots land in `tests/output/`.

## Known limits

- **Not yet run against the real services.** The tests mock them. Each source must allow browser
  (cross-origin) requests; the app names any source that doesn't answer and carries on. The
  certificate-log services are the likeliest to refuse or rate-limit, in which case Hostnames
  shows "No reading".
- Reports live in one browser. Clearing site data removes them; there are no accounts or sync.
- Hostname checks stop at 150 names per report. DKIM is checked at 14 common selectors.
