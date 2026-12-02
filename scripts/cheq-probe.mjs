#!/usr/bin/env node
/**
 * cheq-probe.mjs <url> <tag> — load a CHEQ-protected site, find the CHEQ tag
 * (its.<domain>/i/<hash>.js etc), capture the detection-engine requests and
 * any telemetry/event endpoints. Logs all cheqzone/tag-domain traffic.
 */
import { chromium } from 'playwright';
import { mkdirSync, writeFileSync } from 'node:fs';

const target = process.argv[2];
const tag = process.argv[3] || 'probe';
const sink = { reqs: [], resp: [] };

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US', viewport: { width: 1440, height: 900 },
});
const page = await ctx.newPage();
page.on('request', r => sink.reqs.push({ u: r.url(), t: r.resourceType(), m: r.method() }));
page.on('response', async r => {
  const u = r.url();
  if (/cheq|its\.|po\.|tag\.|paradome|clickcease/i.test(u) && !/doubleclick|googletag/i.test(u)) {
    let len = '?';
    try { len = (await r.body()).byteLength; } catch (e) {}
    sink.resp.push({ s: r.status(), len, u: u.slice(0, 220) });
    console.log('CHEQ RESP', r.status(), len, u.slice(0, 240));
  }
});
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 150)); }
await page.waitForTimeout(14000);
console.log('PAGE', (await page.title().catch(()=>'?')).slice(0, 80), '|', page.url().slice(0, 110));
// find cheq tag scripts in DOM
const scripts = await page.evaluate(() => [...document.querySelectorAll('script[src],iframe[src]')].map(e => e.src || e.getAttribute('src')).filter(s => /cheq|its\.|paradome/i.test(s))).catch(() => []);
console.log('cheq-related script/iframe srcs in DOM:', scripts.length);
for (const s of scripts) console.log('  ', s.slice(0, 180));
const inauth = sink.reqs.filter(r => /cheq|its\.|paradome|ob\.cheqzone/i.test(r.u));
console.log('cheq reqs total:', inauth.length);
for (const r of inauth.slice(0, 25)) console.log(' ', r.m, r.t, r.u.slice(0, 200));
mkdirSync('/tmp/opencode/cheq', { recursive: true });
writeFileSync(`/tmp/opencode/cheq/${tag}-probe.json`, JSON.stringify({ target, scripts, sink }, null, 2));
console.log('wrote /tmp/opencode/cheq/' + tag + '-probe.json');
await browser.close();
