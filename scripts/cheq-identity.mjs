#!/usr/bin/env node
/**
 * cheq-identity.mjs <url> <tag> — test whether CHEQ's device identity
 * (_cq_duid / _cq_suid / _cq_session / _cq_s cookies) is client-mintable:
 * pre-seed forged values, load the site, see if they ship verbatim in the
 * /ct beacon or get reissued by the server.
 */
import { chromium } from 'playwright';
import { randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';

const target = process.argv[2];
const tag = process.argv[3] || 'probe';
const FORGE_DUID = '9.' + Date.now() + '.' + randomBytes(8).toString('base64url');
const FORGE_SUID = '9.' + Date.now() + '.' + randomBytes(8).toString('base64url');

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US', viewport: { width: 1440, height: 900 },
});
const host = new URL(target).hostname;
await ctx.addCookies([
  { name: '_cq_duid', value: FORGE_DUID, domain: host, path: '/', httpOnly: false, secure: true },
  { name: '_cq_suid', value: FORGE_SUID, domain: host, path: '/', httpOnly: false, secure: true },
]);
const page = await ctx.newPage();
const ctBeacons = [];
page.on('request', r => {
  if (/obs\.cheqzone\.com\/ct/.test(r.url())) {
    const u = r.url();
    const pick = {};
    for (const k of ['uvid', 'duid', 'suid', 'sid', 'ch', 'id']) {
      const m = u.match(new RegExp('[?&]' + k + '=([^&]*)'));
      if (m) pick[k] = decodeURIComponent(m[1]);
    }
    ctBeacons.push(pick);
    console.log('CT beacon', JSON.stringify(pick));
  }
});
page.on('response', r => {
  if (/obs\.cheqzone\.com/.test(r.url())) console.log('RESP', r.status(), r.url().slice(0, 120));
});
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 150)); }
await page.waitForTimeout(15000);
const cookies = (await ctx.cookies()).filter(c => /_cq/.test(c.name));
for (const c of cookies) console.log('cookie', c.name, '=', String(c.value).slice(0, 50), '| matches forge:', c.value === FORGE_DUID || c.value === FORGE_SUID);
console.log('FORGE_DUID', FORGE_DUID, '\nFORGE_SUID', FORGE_SUID);
mkdirSync('/tmp/opencode/cheq/results', { recursive: true });
writeFileSync(`/tmp/opencode/cheq/results/${tag}-identity-${Date.now()}.json`, JSON.stringify({ target, FORGE_DUID, FORGE_SUID, ctBeacons, cookies }, null, 2));
await browser.close();
