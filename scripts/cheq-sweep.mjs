#!/usr/bin/env node
/**
 * cheq-sweep.mjs — hyper-liberal API-surface sweep of the CHEQ engine on a
 * live site. Hooks every plausible string/streaming/crypto primitive and logs
 * everything, then tries to decode captured blobs with the engine's known
 * transforms (XOR-214, XOR-9, unescape/encodeURIComponent UTF-8 round trip).
 */
import { chromium } from 'playwright';
import { mkdirSync, writeFileSync } from 'node:fs';

const target = process.argv[2] || 'https://melio.com/';
const tag = process.argv[3] || 'melio';

const INIT = `(() => {
  window.__sw = window.__sw || { json: [], btoa: [], atob: [], unesc: [], esc: [], enc: [], dec: [], u8: [], te: [], td: [], rand: [], cookie: [], storage: [], xhr: [], fetch: [], beacon: [] };
  const push = (k, v) => { try { window.__sw[k].push(v); } catch (e) {} };
  // JSON.stringify — payload serialization chokepoint
  const RS = JSON.stringify;
  JSON.stringify = function (v, r, sp) {
    try {
      if (v && typeof v === 'object') {
        const keys = Object.keys(v);
        if (keys.length > 5 || /_cq|cheq|duid|suid|uvid|canvas|webgl|navigator|finger|screen|ss|io|tc/i.test(JSON.stringify(keys))) {
          push('json', { ts: Date.now(), keys: keys.slice(0, 80), full: RS(v, r, sp).slice(0, 300000) });
        }
      }
    } catch (e) {}
    return RS.call(this, v, r, sp);
  };
  // btoa/atob
  const RB = window.btoa;
  window.btoa = function (s) { try { if (s && s.length > 20) push('btoa', { ts: Date.now(), s: s.slice(0, 300000) }); } catch (e) {} return RB.call(this, s); };
  const RA = window.atob;
  window.atob = function (s) { try { if (s && s.length > 20) push('atob', { ts: Date.now(), s: s.slice(0, 300000) }); } catch (e) {} return RA.call(this, s); };
  // unescape / escape / encodeURIComponent / decodeURIComponent
  const RU = window.unescape;
  window.unescape = function (s) { try { push('unesc', { ts: Date.now(), s: String(s).slice(0, 300000) }); } catch (e) {} return RU.call(this, s); };
  const RE = window.escape;
  window.escape = function (s) { try { push('esc', { ts: Date.now(), s: String(s).slice(0, 200000) }); } catch (e) {} return RE.call(this, s); };
  const RENC = window.encodeURIComponent;
  window.encodeURIComponent = function (s) { try { if (String(s).length > 100) push('enc', { ts: Date.now(), s: String(s).slice(0, 200000) }); } catch (e) {} return RENC.call(this, s); };
  const RDEC = window.decodeURIComponent;
  window.decodeURIComponent = function (s) { try { if (String(s).length > 100) push('dec', { ts: Date.now(), s: String(s).slice(0, 200000) }); } catch (e) {} return RDEC.call(this, s); };
  // Uint8Array constructor (payload byte building)
  const RU8 = window.Uint8Array;
  window.Uint8Array = new Proxy(RU8, {
    construct(t, a) { try { const o = new t(...a); push('u8', { ts: Date.now(), len: a[0] && a[0].length ? a[0].length : (typeof a[0] === 'number' ? a[0] : 0), head: Array.from(o.slice(0, 32)) }); return o; } catch (e) { return Reflect.construct(t, a); } },
    apply(t, th, a) { try { const o = t(...a); push('u8', { ts: Date.now(), len: o.length, head: Array.from(o.slice(0, 32)) }); return o; } catch (e) { return Reflect.apply(t, th, a); } },
  });
  // TextEncoder/TextDecoder
  const RTE = window.TextEncoder;
  if (RTE) window.TextEncoder = new Proxy(RTE, {
    construct(t, a) { const o = new t(...a); const en = o.encode.bind(o); o.encode = function (s) { try { const b = en(s); if (b && b.length > 20) push('te', { ts: Date.now(), len: b.length, head: Array.from(b.slice(0, 32)) }); return b; } catch (e) {} return en(s); }; return o; },
  });
  const RTD = window.TextDecoder;
  if (RTD) window.TextDecoder = new Proxy(RTD, {
    construct(t, a) { const o = new t(...a); const de = o.decode.bind(o); o.decode = function (b) { try { const s = de(b); if (b && b.length > 20) push('td', { ts: Date.now(), len: b.length, head: Array.from(b.slice(0, 32)), s: s.slice(0, 2000) }); return s; } catch (e) {} return de(b); }; return o; },
  });
  // Math.random / crypto.getRandomValues
  const RM = Math.random;
  Math.random = function () { const v = RM.call(this); push('rand', { ts: Date.now(), v }); return v; };
  // document.cookie setter
  try {
    const dc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
    const set = dc.set;
    dc.set = function (v) { try { push('cookie', { ts: Date.now(), set: String(v).slice(0, 2000) }); } catch (e) {} return set.call(this, v); };
    Object.defineProperty(Document.prototype, 'cookie', dc);
  } catch (e) {}
  // localStorage / sessionStorage
  for (const [k, st] of [['localStorage', window.localStorage], ['sessionStorage', window.sessionStorage]]) {
    try {
      const ss = st && st.setItem;
      if (ss) st.setItem = function (name, value) { try { push('storage', { ts: Date.now(), k, name, value: String(value).slice(0, 2000) }); } catch (e) {} return ss.call(this, name, value); };
    } catch (e) {}
  }
  // XHR + fetch + beacon
  const origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u) { this._url = u; return origOpen.call(this, m, u); };
  const origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (body) {
    try {
      if (this._url && /cheqzone|cheq\.ai/.test(this._url)) {
        push('xhr', { ts: Date.now(), url: this._url, body: typeof body === 'string' ? body.slice(0, 200000) : (body && typeof body.entries === 'function' ? 'formdata' : String(body)) });
      }
    } catch (e) {}
    return origSend.call(this, body);
  };
  const RF = window.fetch;
  window.fetch = function (input, init) {
    try {
      const u = typeof input === 'string' ? input : input && input.url;
      if (u && /cheqzone|cheq\.ai/.test(u)) push('fetch', { ts: Date.now(), url: u, m: init && init.method, body: (init && typeof init.body === 'string') ? init.body.slice(0, 200000) : null });
    } catch (e) {}
    return RF.call(this, input, init);
  };
  const SB = navigator.sendBeacon && navigator.sendBeacon.bind(navigator);
  if (SB) navigator.sendBeacon = function (u, data) {
    try { if (/cheqzone|cheq\.ai/.test(u)) push('beacon', { ts: Date.now(), url: u, data: typeof data === 'string' ? data.slice(0, 100000) : (data instanceof Blob ? 'Blob(' + data.size + ')' : String(data)) }); } catch (e) {}
    return SB(u, data);
  };
})();`;

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US', viewport: { width: 1440, height: 900 },
});
await ctx.addInitScript({ content: INIT });
const page = await ctx.newPage();
page.on('response', async r => {
  if (/obs\.cheqzone\.com\/(ct|mon|dc)/.test(r.url())) {
    let t = ''; try { t = await r.text(); } catch (e) {}
    console.log('RESP', r.status(), r.url().slice(0, 100), '|', t.slice(0, 200).replace(/\s+/g, ' '));
  }
});
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 150)); }
await page.waitForTimeout(5000);
try { await page.mouse.move(300, 250); await page.waitForTimeout(300); await page.mouse.move(700, 500); await page.waitForTimeout(300); await page.mouse.wheel(0, 800); await page.waitForTimeout(500); await page.locator('a').first().hover({ timeout: 2500 }).catch(() => {}); } catch (e) {}
await page.waitForTimeout(12000);
const cap = await page.evaluate(() => window.__sw).catch(() => null);
mkdirSync('/tmp/opencode/cheq/results', { recursive: true });
const out = `/tmp/opencode/cheq/results/${tag}-sweep-${Date.now()}.json`;
writeFileSync(out, JSON.stringify(cap, null, 2));
const c = cap || {};
console.log('captures: json', c.json?.length, '| btoa', c.btoa?.length, '| atob', c.atob?.length, '| unescape', c.unesc?.length, '| enc', c.enc?.length, '| u8', c.u8?.length, '| te', c.te?.length, '| rand', c.rand?.length, '| cookie', c.cookie?.length, '| storage', c.storage?.length, '| xhr', c.xhr?.length, '| fetch', c.fetch?.length, '| beacon', c.beacon?.length);
// highlight interesting captures
for (const j of (c.json || []).slice(0, 8)) console.log('JSON.stringify keys:', (j.keys || []).join(', ').slice(0, 200));
for (const b of (c.btoa || []).slice(0, 10)) {
  let d9 = '', d214 = '';
  try { const raw = Buffer.from(b.s, 'latin1'); let o = ''; for (let i = 0; i < raw.length; i++) o += String.fromCharCode(raw[i] ^ 9); d9 = o; } catch (e) {}
  try { const raw = Buffer.from(b.s, 'latin1'); let o = ''; for (let i = 0; i < raw.length; i++) o += String.fromCharCode(raw[i] ^ 214); d214 = o; } catch (e) {}
  const t9 = d9 && d9.includes('{') ? JSON.stringify(d9.slice(0, 250)) : '';
  const t214 = d214 && d214.includes('{') ? JSON.stringify(d214.slice(0, 250)) : '';
  console.log('btoa', b.s.slice(0, 30), '... xor9:', t9 || d9.slice(0, 80), '| xor214:', t214 || d214.slice(0, 80));
}
for (const u of (c.unesc || []).slice(0, 10)) console.log('unescape arg:', JSON.stringify(u.s).slice(0, 200));
for (const t of (c.te || []).slice(0, 8)) console.log('TextEncoder len', t.len, 'head', JSON.stringify(t.head));
for (const t of (c.td || []).slice(0, 8)) console.log('TextDecoder len', t.len, '->', JSON.stringify(t.s).slice(0, 200));
for (const x of (c.xhr || []).slice(0, 12)) console.log('XHR', x.url.slice(0, 140), '| body', String(x.body).slice(0, 160));
console.log('wrote', out);
await browser.close();
