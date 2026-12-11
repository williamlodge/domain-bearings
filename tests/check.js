// Browser checks for Domain Bearings. Run: node tests/check.js
const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');
const http = require('http');
const ROOT = path.resolve(__dirname, '..');
const OUT = path.join(__dirname, 'output');
fs.mkdirSync(OUT, { recursive: true });
const results = [];
const ok = (name, cond, extra) => results.push((cond ? 'PASS ' : 'FAIL ') + name + (extra && !cond ? '  -> ' + extra : ''));
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };

const server = http.createServer((req, res) => {
  let rel = decodeURIComponent(req.url.split('?')[0]);
  if (rel.endsWith('/')) rel += 'index.html';
  const file = path.join(ROOT, rel);
  if (!file.startsWith(ROOT) || !fs.existsSync(file)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream' });
  res.end(fs.readFileSync(file));
});

const finished = (page) => page.waitForFunction(() => { const s = document.querySelector('#live-report .status-line'); return s && s.textContent.startsWith('Finished'); }, null, { timeout: 60000 });
const CORS = { 'access-control-allow-origin': '*' };

// a tiny fake internet: DNS zone, certificate log, registry
function mockNet(page, state) {
  const TN = { A: 1, MX: 15, TXT: 16, AAAA: 28, NS: 2, CAA: 257, SOA: 6 };
  return Promise.all([
    page.route('https://cloudflare-dns.com/**', (r) => { state.cf++; r.abort(); }),           // forces the fallback resolver
    page.route('https://dns.google/**', (r) => {
      state.google++;
      const u = new URL(r.request().url()); const n = u.searchParams.get('name'), t = u.searchParams.get('type');
      const known = Object.keys(state.zone).some((k) => k.startsWith(n + '|'));
      const recs = state.zone[n + '|' + t] || [];
      const special = n.startsWith('_') || n.includes('._domainkey.') || n.startsWith('default._bimi');
      r.fulfill({ contentType: 'application/json', headers: CORS, body: JSON.stringify({ Status: known || special ? 0 : 3, AD: true, Answer: recs.map((d) => ({ name: n, type: TN[t], data: d })) }) });
    }),
    page.route('https://api.certspotter.com/**', (r) => r.fulfill({ status: 429, headers: CORS, body: '{}' })),
    page.route('https://crt.sh/**', (r) => r.fulfill({ contentType: 'application/json', headers: CORS, body: JSON.stringify(state.certs) })),
    page.route('https://rdap.org/**', (r) => state.rdap ? r.fulfill({ contentType: 'application/json', headers: CORS, body: JSON.stringify(state.rdap) }) : r.fulfill({ status: 404, headers: CORS, body: '{}' }))
  ]);
}

(async () => {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const SITE = 'http://127.0.0.1:' + server.address().port + '/';
  const browser = await chromium.launch();

  // ---- 1. sample report on desktop ----
  let ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2, acceptDownloads: true });
  let page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(SITE);
  await page.screenshot({ path: path.join(OUT, 'lookup-desktop.png') });
  await page.click('#sample');
  await finished(page);
  const txt = (sel) => page.textContent(sel);
  ok('sample: all 4 bearings read', /All 4 bearings read/.test(await txt('#live-report .status-line')), await txt('#live-report .status-line'));
  ok('sample: not saved', !/Saved to Reports/.test(await txt('#live-report .status-line')) && (await page.evaluate(() => window.Store.all().length)) === 0);
  ok('sample: mail verdict', /Monitoring only/.test(await txt('.panel[data-mod="mail"] .verdict')));
  const rows = await page.$$eval('.panel[data-mod="hosts"] tbody tr', (trs) => trs.map((tr) => [...tr.children].map((td) => td.textContent)));
  ok('sample: 11 hostnames', rows.length === 11, String(rows.length));
  ok('sample: dangling alias flagged', rows.some((r) => r[0].startsWith('shop.') && r[1] === 'Dangling alias'));
  ok('sample: registration + network', /Quayside Names/.test(await txt('.panel[data-mod="reg"]')) && /TIDEWATER-HOSTING/.test(await txt('.panel[data-mod="reg"]')));
  const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#live-report [data-act="csv"]')]);
  ok('sample: CSV export', fs.readFileSync(await dl.path(), 'utf8').trim().split('\r\n').length === 12);
  const [dj] = await Promise.all([page.waitForEvent('download'), page.click('#live-report [data-act="json"]')]);
  const json = JSON.parse(fs.readFileSync(await dj.path(), 'utf8'));
  ok('sample: JSON export', json.domain === 'harbourline.example' && json.sample === true && !!json.readings.dns);
  await page.mouse.move(0, 0);
  await page.screenshot({ path: path.join(OUT, 'report-desktop.png'), fullPage: true });
  ok('sample: no page errors', errors.length === 0, errors.join(' | '));
  await page.fill('#domain', 'not a domain'); await page.click('#run');
  ok('invalid domain rejected', await page.isVisible('#domain-error'));
  await ctx.close();

  // ---- 2. live path, saved reports and change tracking ----
  ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });
  page = await ctx.newPage();
  const errors2 = [];
  page.on('pageerror', (e) => errors2.push(e.message));
  const state = {
    cf: 0, google: 0, rdap: null,
    zone: {
      'secure.test|A': ['192.0.2.10'], 'secure.test|MX': ['0 .'],
      'secure.test|TXT': ['"v=spf1 -all"', '"<img src=x onerror=window.__xss=1>"'],
      '_dmarc.secure.test|TXT': ['"v=DMARC1; p=reject; rua=mailto:d@secure.test"'],
      'www.secure.test|A': ['192.0.2.10']
    },
    certs: [{ common_name: '*.secure.test', name_value: 'www.secure.test\nevil.other.test', not_before: '2026-10-01T00:00:00' }]
  };
  await mockNet(page, state);
  await page.goto(SITE + '?d=Secure.TEST');
  ok('?d= prefill normalised', (await page.inputValue('#domain')) === 'secure.test');
  await page.click('#run'); await finished(page);
  ok('live: resolver fallback used', state.cf > 0 && state.google > 0);
  ok('live: strong mail config is protected', /should be rejected/.test(await page.textContent('.panel[data-mod="mail"] .verdict')));
  ok('live: hostile TXT shown as text', (await page.evaluate(() => window.__xss)) === undefined && (await page.textContent('.panel[data-mod="dns"]')).includes('<img src=x'));
  const hostText = await page.textContent('.panel[data-mod="hosts"]');
  ok('live: failed source named, other used', /Cert Spotter gave no reading \(rate limited/.test(hostText) && /www\.secure\.test/.test(hostText));
  ok('live: out-of-scope name dropped', !/evil\.other\.test/.test(hostText));
  ok('live: failed bearing reported', /1 of 4 bearings could not be read/.test(await page.textContent('#live-report .status-line')));
  ok('live: saved', /Saved to Reports/.test(await page.textContent('#live-report .status-line')) && (await page.textContent('#reports-count')) === '1');
  ok('live: first run shows no change block', (await page.$('#live-report .changes')) === null);

  // the domain changes, then a second run
  state.zone['secure.test|A'] = ['192.0.2.99'];
  state.zone['_dmarc.secure.test|TXT'] = ['"v=DMARC1; p=none"'];
  state.zone['new.secure.test|A'] = ['192.0.2.50'];
  delete state.zone['www.secure.test|A'];
  state.certs.push({ common_name: 'new.secure.test', name_value: 'new.secure.test', not_before: '2026-12-01T00:00:00' });
  await page.waitForTimeout(1100);
  await page.click('#run'); await finished(page);
  const changes = await page.textContent('#live-report .changes');
  ok('rerun: change block present', /changes? since/.test(changes), changes);
  ok('rerun: new A record', /A 192\.0\.2\.99/.test(changes));
  ok('rerun: removed A record', /A 192\.0\.2\.10/.test(changes));
  ok('rerun: new hostname', /new\.secure\.test \(resolves\)/.test(changes), changes);
  ok('rerun: host stopped resolving', /www\.secure\.test: Resolves → Gone/.test(changes), changes);
  ok('rerun: mail verdict change', /Verdict went from/.test(changes));
  await page.screenshot({ path: path.join(OUT, 'changes-desktop.png') });

  await page.click('.tabs a[data-tab="reports"]');
  await page.waitForSelector('.report-rows li');
  ok('reports: two rows', (await page.$$('.report-rows li')).length === 2);
  ok('reports: tab marked current', (await page.getAttribute('.tabs a[data-tab="reports"]', 'aria-current')) === 'page');
  await page.screenshot({ path: path.join(OUT, 'reports-desktop.png') });
  await page.click('.report-rows li:first-child .row-main');
  await page.waitForSelector('#saved-report .panels');
  ok('saved view: panels + changes', (await page.$$('#saved-report .panel')).length === 4 && /changes? since/.test(await page.textContent('#saved-report .changes')));
  await page.reload();
  await page.waitForSelector('#saved-report .panels');
  ok('saved view: survives reload', /secure\.test/.test(await page.textContent('#saved-report .report-title')));
  page.once('dialog', (d) => d.accept());
  await page.click('#saved-report [data-act="delete"]');
  await page.waitForSelector('.report-rows li');
  ok('delete: one row left', (await page.$$('.report-rows li')).length === 1 && (await page.textContent('#reports-count')) === '1', (await page.$$('.report-rows li')).length + ' rows, count ' + (await page.textContent('#reports-count')) + ', hash ' + (await page.evaluate(() => location.hash)));
  await page.goto(SITE + '#/report/nope');
  ok('missing report handled', /isn't saved/.test(await page.textContent('#saved-report')));
  await page.goto(SITE + '#/sources');
  ok('sources view', await page.isVisible('.sources') && !(await page.isVisible('#recon')));
  ok('live: no page errors', errors2.length === 0, errors2.join(' | '));

  // ---- 3. offline shell ----
  await page.goto(SITE);
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload();
  await ctx.setOffline(true);
  let offlineOk = true;
  try { await page.reload(); } catch (_) { offlineOk = false; }
  ok('offline: app shell loads', offlineOk && await page.isVisible('#recon'));
  await page.click('.tabs a[data-tab="reports"]');
  await page.waitForSelector('.report-rows li', { timeout: 5000 }).catch(() => {});
  ok('offline: saved reports readable', (await page.$$('.report-rows li')).length === 1);
  await ctx.setOffline(false);
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.webmanifest'), 'utf8'));
  ok('manifest icons exist', manifest.icons.every((i) => fs.existsSync(path.join(ROOT, i.src))));
  await ctx.close();

  // ---- 4. total outage ----
  ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  page = await ctx.newPage();
  await page.route(/^https:\/\/(cloudflare-dns\.com|dns\.google|api\.certspotter\.com|crt\.sh|rdap\.org)\//, (r) => r.abort());
  await page.goto(SITE);
  await page.fill('#domain', 'example.org'); await page.click('#run'); await finished(page);
  ok('outage: finishes, nothing saved', /4 of 4 bearings could not be read/.test(await page.textContent('#live-report .status-line')) && (await page.evaluate(() => window.Store.all().length)) === 0);
  ok('outage: button re-enabled', !(await page.isDisabled('#run')));
  await ctx.close();

  // ---- 5. phone ----
  ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2 });
  page = await ctx.newPage();
  await page.goto(SITE);
  await page.screenshot({ path: path.join(OUT, 'lookup-phone.png') });
  await page.click('#sample'); await finished(page);
  ok('phone: no sideways page scroll', !(await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth)));
  await page.screenshot({ path: path.join(OUT, 'report-phone.png'), fullPage: true });
  await ctx.close();

  await browser.close(); server.close();
  console.log(results.join('\n'));
  process.exit(results.some((r) => r.startsWith('FAIL')) ? 1 : 0);
})().catch((e) => { console.log(results.join('\n')); console.error(e); process.exit(2); });
