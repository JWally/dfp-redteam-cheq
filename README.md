# CHEQ (Go-to-Market Security) — live tag & identity red-team

CHEQ's click-fraud/IVT tag keeps its fingerprint snapshot in a server-issued `e=` token — but the identity it keys on (`_cq_duid`/`_cq_suid`) is a plain client cookie pair that ships verbatim and gets accepted, and the classifier's verdict is fired *to Bing and Meta from our own browser*. The sharpest surprise: forging a fresh identity did **not** buy a clean verdict — CHEQ still classified the headless session as invalid traffic, proving the identity and behaviour channels are separable.

Authorized **public-asset analysis** of the CHEQ detection tag on live deployments: **melio.com** (primary), plus **newcastle.edu.au** and **vivint.com**; urlscan shows the same `*cheqzone.com` infra on ~370 recent scans incl. Palo Alto Networks, Toyota JP, KOSE. No customer data touched; telemetry observed via normal page loads.

## At a Glance

| | |
| --- | --- |
| **Read** | 🟡 Server snapshot opaque (`e=` token); analytics event stream plaintext |
| **Tamper** | 🟢 `_cq_duid`/`_cq_suid` forgeable in one line, accepted verbatim |
| **Mint** | 🟢 Fresh identity per run by re-seeding cookies; client-minted analytics `device_id` |
| **Verdict** | 🟢 Client-observable — `Invalid_Users` fired to Bing/Meta from the browser |
| **Proof model** | Server `/ct` token (`e=` blob to `/mon`) + client-set identity cookies |
| **Reviewed grade** | 2 |
| **Scope** | Live on melio.com / newcastle.edu.au / vivint.com; `e=` blob not decrypted or reforged |
| **Atlas** | [dfp-redteam-index](https://github.com/JWally/dfp-redteam-index) · [Click-Fraud & Ad Verification dossier](https://github.com/JWally/dfp-redteam-index/blob/main/dossiers/04-click-fraud-and-ad-verification.md) · [Integration & API shapes](https://github.com/JWally/dfp-redteam-index/blob/main/guides/INTEGRATION_AND_API_SHAPES.md) · [Quirks & novelties](https://github.com/JWally/dfp-redteam-index/blob/main/guides/QUIRKS_AND_NOVELTIES.md) · [Proof models & crypto](https://github.com/JWally/dfp-redteam-index/blob/main/guides/PROOF_MODELS_AND_CRYPTO.md) |

## How It Works & Integrates

The tag is a per-site webpack engine (~165 KB) loaded from `ob.cheqzone.com/i/<md5>.js`, followed by a beacon flight against `obs.cheqzone.com`:

```
<script src="ob.cheqzone.com/i/<md5>.js">          # per-site detection engine (~165 KB, webpack)
GET  obs.cheqzone.com/ct?id=<tagid>&...&uvid=<uuid>&ch=cheq4ppc
     -> 200 JSON-like: __ctcg_ct_<id>_exec({"tc":<hex>,"mon":<hex>})
POST obs.cheqzone.com/mon   body: e=<server-issued hex token>
GET  obs.cheqzone.com/tracker/tc_imp.gif?e=<hex>  # impression tracker
GET/POST obs.cheqzone.com/dc/1                     # sampled event telemetry
GET  bat.bing.com/action?ec=CHEQ&el=Invalid_Users / facebook.com/tr?ev=CHEQ
     # CHEQ signals the ad platform with its verdict
```

Cookies set by the engine: `_cq_duid` (device id), `_cq_suid` (user id), `_cq_session`, `_cq_s` — all **client-side** (no HttpOnly flag observed).

Per-site tag ids observed: melio `…/ct?id=9509`, newcastle `…/ct?id=6093`, vivint `…/ct?id=12850`. Engine md5s per site (Melio `47f20c4e…`, Vivint `4b801dde…`). The RTI (server-side) API lives at `rti-<region>.cheqzone.com` per their middleware docs; `ch=cheq4ppc` marks the paid-click channel.

**Two id channels run in parallel, and that's the whole design:**

- **Server-issued `e=` token** (returned from `/ct`, posted to `/mon`) — the actual fingerprint snapshot. This is the one real control.
- **Client-issued cookies `_cq_duid` / `_cq_suid`** — the persisted identity the server keys on.

The vendor's backend exposes the token and the `tc`/`mon` hex blobs; it intentionally withholds the snapshot contents. What it *doesn't* withhold is the identity — that's asserted by the client.

## How We Took It Apart

Three layered approaches, each hitting a different chokepoint:

1. **Static engine decode.** The engine's string table is a flat `On(n,t) = charCode XOR (t||214)` plus `Ct(n) = btoa(n)`. Single-steppable, inverts trivially; recovered event names and endpoint paths from `results/melio-engine-47f20c4e.js`.
2. **Identity forge** (`cheq-identity.mjs`). Pre-seed `_cq_duid` and `_cq_suid` before load. The next `/ct` beacon shipped both **verbatim** (`duid=9.1796174470412.…`, `suid=9.1796174470412.…`); the server did **not** reissue them; still returned 200.
3. **Hyper-liberal sweep** (`cheq-sweep.mjs`). Hooked `JSON.stringify`, `btoa`/`atob`, `unescape`/`encodeURIComponent`, `TextEncoder`/`TextDecoder`, `Uint8Array`, `Math.random`, `document.cookie`, storage, XHR/fetch/beacon.

The `unescape` hook was the winner — it caught CHEQ building its own analytics event in plaintext. What stayed opaque: the `/mon` `e=` blob. We did **not** decrypt or reforge it; the fingerprint snapshot itself stays server-side.

## Signals, Tells & Live Behavior

**Identity mint (proved live on melio.com).** Forge two cookies before load:

```
document.cookie: _cq_duid=9.<ts>.<rand> ; _cq_suid=9.<ts>.<rand>
```

Observed `/ct` beacon on the forged run:

```
uvid=82ab2a20-…  duid=9.1796174470412.…  suid=9.1796174470412.…  (verbatim, ours)
sid=1.<ts>.<rand>  ch=cheq4ppc  id=9509
```

Cookies after load matched our forgery exactly and were **not** reissued. `/ct` still 200. A fresh `uvid` per session (client UUID-ish) rides alongside the forged duid/suid; `ch=cheq4ppc`, `ag=4270235709`, `hl=2`, `op=0` context params.

**Verdict events from a clean (unmodified) run.** On a plain headless load of melio.com, the engine fired:

```json
bat.bing.com/action/0?ti=26143282&…&ec=CHEQ&el=Invalid_Users&ev=0&ea=Invalid_User
facebook.com/tr/?id=982549314198545&ev=CHEQ&… (cud external_id present)
```

CHEQ classified our headless session as invalid traffic and signalled Bing/Meta from our browser — before we touched anything.

**Analytics payload, full plaintext (live).** The `unescape` hook caught CHEQ building its own Amplitude-style event (`library: amplitude-js 5.2.2`):

```json
{"device_id":"d2c03ea9-4983-4bf2-9d0c-eaaf4d63d03aR",   // client-minted UUID + "R"
 "user_id":null, "timestamp":1796175062386, "event_id":1,
 "session_id":1796175062383, "event_type":"Loaded a Page",
 "platform":"Web", "os_name":"Chrome", "os_version":"131",
 "device_model":"Linux", "language":"en-US",
 "event_properties":{"path":"/","referrer":"","search":"",
   "title":"…Melio","url":"https://melio.com/","pageTitle":"…","pagePath":"/"},
 "user_properties":{}, "uuid":"e9c27893-…","library":{"name":"amplitude-js","version":"5.2.2"},
 "sequence_number":1, "groups":{},"group_properties":{},
 "user_agent":"Mozilla/5.0 …Chrome/131.0.0.0"}
```

The `TextDecoder` hook also captured the SSE channel CHEQ uses to push the ad-platform signal fetches (Google viewthrough conversion URLs with full click params) — the verdict-signalling layer, now visible as events.

## Quirks & Novelties

- **The verdict is client-observable.** CHEQ fires platform-side invalid-traffic events from the browser — well documented in ad-tech literature, less commonly seen as a red-team artifact.
- **`ch=cheq4ppc`** — a per-channel marker for paid-click enforcement.
- **XOR-214 + base64 engine obfuscation** — cheap to build, completely reversible by anyone who reads the bundle. The default key is literally `214`.
- **`device_id` ends in `R`** — a client-minted UUID generated by the page; the durable identity channel is still the cookie pair.
- **Two channels are separable.** Forge a clean identity → still classified invalid. Good for CHEQ (their classifier caught the headless browser), but it proves identity and behaviour aren't linked.
- **The `e=` token is genuinely server-issued** — the fingerprint snapshot lives there, not in the client. That's the one real control.

## Strengths, Weaknesses & Builder Takeaway

**Copy:**
- Server-issued opaque tokens (`tc`/`mon` hex blobs) for the fingerprint snapshot, with client cookies used only as *advisory* identity, never as proof.
- Analytics plaintext build path — transparent to defenders auditing their own sensor.

**Avoid:**
- The XOR-214 + base64 obfuscation. Pure theatre.
- Ever trusting `_cq_duid` / `_cq_suid` as a bound identity. HMAC or nonce-bind them server-side.
- Firing the verdict from the browser. A patched sensor flips what gets signalled to the ad platform — fetch the verdict server-side instead.

**Honest boundary.** The `/mon` `e=` blob is server-issued; we did not decrypt/reforge it — the fingerprint snapshot stays server-side (unit-tested assertion only). A forged device cookie gives a fresh *identity*, not a clean *verdict*: CHEQ's classifier still saw a headless browser and signalled invalid traffic even with fresh identity. Network-layer signals (IP/ASN, TLS/JA3/JA4, HTTP/2 fingerprint, behavioral cadence, ad-click context) are untouched by cookie forgery, as in every other repo in this project. The hybrid attacker who both mints a clean cookie *and* patches the sensor is the interesting case — and it wasn't tested.

## Demo, Artifacts & Files

**Scripts (`scripts/`):**

- `cheq-probe.mjs <url> <tag>` — find the tag + beacon flight on any site.
- `cheq-sniff.mjs <url> <tag>` — capture `/ct`, `/mon`, `dc/1`, cookies.
- `cheq-identity.mjs <url> <tag>` — forge `_cq_duid`/`_cq_suid`, verify verbatim ship.
- `cheq-sweep.mjs <url> <tag>` — hyper-liberal hook sweep (JSON.stringify/btoa/atob/unescape/TextEncoder/Uint8).

**Repro:**

```bash
node scripts/cheq-probe.mjs   https://melio.com/ melio       # find tag + flight
node scripts/cheq-sniff.mjs   https://melio.com/ melio       # capture tokens + cookies
node scripts/cheq-identity.mjs https://melio.com/ melio      # forge cookies -> verbatim
node scripts/cheq-sweep.mjs   https://melio.com/ melio       # JSON.stringify/btoa/atob/unescape/
                                                            # TextEncoder/Uint8
```

Requires `node` + `playwright` (+ chromium).

**Artifacts & writeups:**

- `CHEQ_LIVE_2026_12_01.md` — full details, engine decode, identity proof, verdict-events evidence, honest boundary.
- `results/melio-engine-47f20c4e.js` — captured per-site engine bundle used for the static decode.
- `package.json` — node/playwright harness deps.

**Markdown files in this repo:**

- `README.md` (this file)
- `CHEQ_LIVE_2026_12_01.md`
