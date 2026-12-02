#!/usr/bin/env node
/**
 * cheq-sniff.mjs <url> <tag> — capture the full CHEQ telemetry flight on a
 * live deployment: /ct beacon params, tc_imp.gif e= blob, dc/1 pings, cookies
 * (_cq_duid etc). Hooks fetch/XHR/sendBeacon and reads response bodies.
 */
import { chromium } from 'playwright';
import { mkdirSync, writeFileSync } from 'node:fs';

const target = process.argv[2];
const tag = process.argv[3] || 'probe';
const sink = { reqs: [], capt: { fetch: [], xhr: [], beacon: [] } };

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US', viewport: { width: 1440, height: 900 },
});
await ctx.addInitScript(() => {
  window.__cheq = window.__cheq || { fetch: [], xhr: [], beacon: [], cookies: [] };
  const rf = window.fetch;
  window.fetch = function (input, init) {
    try {
      const u = typeof input === 'string' ? input : input && input.url;
      let body = null;
      try {
        const b = init && init.body;
        if (typeof b === 'string') body = b.slice(0, 100000);
        else if (b && typeof b.entries === 'function') { body = {}; for (const [k,v] of b.entries()) body[k] = v instanceof Blob ? `Blob(${v.size})` : String(v).slice(0, 400); }
      } catch (e) {}
      if (/cheqzone\.com|cheq\.ai/i.test(u)) window.__cheq.fetch.push({ ts: Date.now(), url: u, m: init?.method, body });
    } catch (e) {}
    return rf.call(this, input, init);
  };
  const rs = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (body) {
    try {
      if (this._url && /cheqzone\.com|cheq\.ai/i.test(this._url)) {
        let b = body;
        if (body && typeof body === 'object' && typeof body.entries === 'function') { b = {}; for (const [k,v] of body.entries()) b[k] = typeof v === 'string' ? v.slice(0,400) : 'Blob'; }
        window.__cheq.xhr.push({ ts: Date.now(), url: this._url, body: b && typeof b === 'string' ? b.slice(0, 100000) : b });
      }
    } catch (e) {}
    return rs.call(this, body);
  };
  const origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u) { this._url = u; return origOpen.call(this, m, u); };
  const sb = navigator.sendBeacon ? navigator.sendBeacon.bind(navigator) : null;
  if (sb) navigator.sendBeacon = function (u, data) {
    try {
      if (/cheqzone\.com|cheq\.ai/i.test(u)) {
        let d = '';
        if (typeof data === 'string') d = data.slice(0, 100000);
        else if (data instanceof Blob) d = 'Blob(' + data.size + ')';
        window.__cheq.beacon.push({ ts: Date.now(), url: u, data: d });
      }
    } catch (e) {}
    return sb(u, data);
  };
});
const page = await ctx.newPage();
page.on('response', async r => {
  const u = r.url();
  if (/cheqzone\.com/.test(u)) {
    let len = '?'; try { len = (await r.body()).byteLength; } catch (e) {}
    sink.reqs.push({ s: r.status(), len, u: u.slice(0, 260) });
    console.log('CHEQ', r.status(), len, u.slice(0, 240));
  }
});
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 150)); }
await page.waitForTimeout(16000);
const cap = await page.evaluate(() => window.__cheq).catch(() => null);
console.log('captured: fetch', cap?.fetch?.length, '| xhr', cap?.xhr?.length, '| beacon', cap?.beacon?.length);
const cookies = await ctx.cookies();
console.log('cookies:', cookies.filter(c => /cheq|_cq|duid/i.test(c.name)).map(c => c.name + '=' + String(c.value).slice(0, 40)));
mkdirSync('/tmp/opencode/cheq/results', { recursive: true });
const out = `/tmp/opencode/cheq/results/${tag}-sniff-${Date.now()}.json`;
writeFileSync(out, JSON.stringify({ target, cap, sink, cookies }, null, 2));
// summarize interesting captures
for (const f of cap?.fetch || []) if (/dc\/1|tc_imp|ct\?/.test(f.url)) console.log('FETCH', f.m, f.url.slice(0, 180), f.body ? '\n  body: ' + String(f.body).slice(0, 300) : '');
for (const b of cap?.beacon || []) console.log('BEACON', b.url.slice(0, 180), b.data ? '\n  data: ' + String(b.data).slice(0, 300) : '');
for (const x of cap?.xhr || []) console.log('XHR', x.url.slice(0, 180), x.body ? '\n  body: ' + String(x.body).slice(0, 300) : '');
console.log('wrote', out);
await browser.close();
