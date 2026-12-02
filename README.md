# CHEQ (Go-to-Market Security) — live tag & identity red-team

Authorized **public-asset analysis** of the CHEQ detection tag (click/ad fraud
& IVT protection) on live deployments: **melio.com** (primary), plus
**newcastle.edu.au** and **vivint.com**; urlscan shows the same `*cheqzone.com`
infra on ~370 recent scans incl. Palo Alto Networks, Toyota JP, KOSE.

No customer data touched; telemetry observed via normal page loads.

## What the tag is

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

Cookies set by the d engine: `_cq_duid` (device id), `_cq_suid` (user id),
`_cq_session`, `_cq_s` — all **client-side** (not HttpOnly).

## What we proved (live)

1. **The engine obfuscation is trivially reversible.** The engine's string
   layer is `On(n,t) = charCode XOR (t||214)` and `Ct(n) = base64` — a static
   XOR + b64, present in the bundle and single-steppable. The `e=` blob CHEQ
   posts to `/mon` is a **server-issued token** (returned from `/ct`), not a
   client-computed fingerprint, so the *payload* side is opaque — but the
   *identity* side and the engine's own obfuscation are not.
2. **Identity is client-mintable (proved live).** We pre-seeded forged
   `_cq_duid`/`_cq_suid` cookies → the next `/ct` beacon shipped them
   **verbatim** (`duid=9.…`, `suid=9.…`) and the server did **not** reissue —
   the accepted device/user identity is a client-asserted cookie pair.
3. **The verdict IS observable client-side.** On a headless run, CHEQ fired
   `bat.bing.com/…ec=CHEQ&el=Invalid_Users` and `facebook.com/tr/…ev=CHEQ`
   — i.e. it classified the session as invalid traffic *and signaled the ad
   platform in real time* from our own browser. (Spoofable-class signal:
   patching the sensor flips what gets reported.)
4. **Fresh `uvid` per session** (client UUID-ish) rides alongside the forged
   duid/suid; `ch=cheq4ppc`, `ag=4270235709`, `hl=2`, `op=0` context params.
5. **The analytics event stream is full plaintext (live capture).** Hooking
   `unescape`/`btoa`/`JSON.stringify` shows CHEQ builds an Amplitude-style
   event (`library: amplitude-js 5.2.2`) with a **client-minted `device_id`**
   (`d2c03ea9-…-d03aR`), `session_id` (client epoch), `event_type: "Loaded a
   Page"`, os/version/device-model/language, full page URL/title — i.e. the
   client-side identity+analytics payload is readable end to end and the
   device id is mintable (matches the forged-cookie result).

## Why this matters vs the other DFP repos

CHEQ is a different design class from the Accertify/InAuth (fixed-XOR blob) and
Signifyd/Oak (ECDH+AES-GCM + client sig) sensors: the *fingerprint* rides server
tokens, but the *identity* the server keys on (`_cq_duid`/`_cq_suid`) is plain
client cookies, and the *classification output* is emitted to ad platforms from
the client. So the trinity lands differently: read payload = opaque; tamper the
identity = yes; mint a "clean" session = yes; influence the signalled verdict =
what the tamper side can demonstrate.

## Scripts (`scripts/`)

- `cheq-probe.mjs <url> <tag>` — find the tag + beacon flight on any site.
- `cheq-sniff.mjs <url> <tag>` — capture `/ct`, `/mon`, `dc/1`, cookies.
- `cheq-identity.mjs <url> <tag>` — forge `_cq_duid`/`_cq_suid`, verify verbatim ship.

## Report

- `CHEQ_LIVE_2026_12_01.md` — full details, engine decode, identity proof,
  verdict-events evidence, honest boundary.

Requires `node` + `playwright` (+ chromium).