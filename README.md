# CHEQ (Go-to-Market Security) — live tag & identity red-team

CHEQ's tag keeps its fingerprint snapshot in a server-issued `e=` token — but the identity it keys on (`_cq_duid`/`_cq_suid`) is a plain client cookie pair that ships verbatim and gets accepted, and the classifier's verdict is fired *to Bing and Meta from our own browser*. The sharpest surprise: forging a fresh identity did **not** buy a clean verdict — CHEQ still classified the headless session as invalid traffic, proving the identity and behaviour channels are separable. The second-sharpest: the "click-fraud tag" is actually a full bot-detection stack — Selenium/ChromeDriver/Phantom/Nightmare/Awesomium/Sequentum probes, Proxy/`Function.prototype.toString` anti-hook, WebGL-in-a-Worker, AudioContext, SpeechSynthesis, Battery, UA-CH high-entropy, media-device enumeration, `chrome-extension://` sync-XHR extension enumeration, pointer-pressure biometrics, autofill detection, clipboard capture, Brave detection, and even Chrome's on-device `LanguageModel`/`LanguageDetector` AI probes.

Authorized **public-asset analysis** of the CHEQ detection tag on live deployments: **melio.com** (primary), plus **newcastle.edu.au** and **vivint.com**; urlscan shows the same `*cheqzone.com` infra on ~370 recent scans incl. Palo Alto Networks, Toyota JP, KOSE. No customer data touched; telemetry observed via normal page loads.

## At a Glance

| | |
| --- | --- |
| **Read** | 🟡 Server snapshot opaque (`e=` token); analytics event stream plaintext; named per-probe signals (`doc-cdc`, `awgl`, `hida`, …) separable |
| **Tamper** | 🟢 `_cq_duid`/`_cq_suid` forgeable in one line, accepted verbatim |
| **Mint** | 🟢 Fresh identity per run by re-seeding cookies; client-minted analytics `device_id` |
| **Verdict** | 🟢 Client-observable — `Invalid_Users` fired to Bing/Meta from the browser |
| **Proof model** | Server `/ct` token (`e=` blob to `/mon`) + client-set identity cookies + named probe signals |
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
GET  obs.cheqzone.com/get?...                      # beacon image-pixel fallback (sendBeacon -> Image)
GET  cq-logs.cheq-platform.com/...                 # second CHEQ logging domain
GET  bat.bing.com/action?ec=CHEQ&el=Invalid_Users / facebook.com/tr?ev=CHEQ
     # CHEQ signals the ad platform with its verdict
```

Cookies set by the engine: `_cq_duid` (device id), `_cq_suid` (user id), `_cq_session`, `_cq_s` — all **client-side** (no HttpOnly flag observed).

Per-site tag ids observed: melio `…/ct?id=9509`, newcastle `…/ct?id=6093`, vivint `…/ct?id=12850`. Engine md5s per site (Melio `47f20c4e…`, Vivint `4b801dde…`). The RTI (server-side) API lives at `rti-<region>.cheqzone.com` per their middleware docs; `ch=cheq4ppc` marks the paid-click channel.

**Two id channels run in parallel, and that's the whole design:**

- **Server-issued `e=` token** (returned from `/ct`, posted to `/mon`) — the actual fingerprint snapshot. This is the one real control.
- **Client-issued cookies `_cq_duid` / `_cq_suid`** — the persisted identity the server keys on.

The vendor's backend exposes the token and the `tc`/`mon` hex blobs; it intentionally withholds the snapshot contents. What it *doesn't* withhold is the identity — that's asserted by the client. And `e=` isn't the only server channel: the bundle also emits **named per-probe signals** (`doc-cdc`, `doc-wsf`, `coae-s`, `clae-s`, `hida`, `awgl`, `mr`, `bnch`, `pem`) via `M(...)`/`Sn(...)` — structured, separable telemetry that rides `dc/1` or `/mon` alongside the opaque blob. The blob is opaque; the individual probe verdicts are not.

The bundle also carries a long third-party/infra domain list beyond CHEQ's own: `fqtag.com` (Flashtalking), `fast.ssqt.io` (Confiant), `cdn-4.convertexperiments.com`/`metrics.convertexperiments.com` (Convert.com), `utt.impactcdn.com`/`www.ojrq.net` (Impact), `s.pinimg.com`/`s.yimg.com`/`s.yimg.jp` (Pinterest/Yahoo), `googleads.g.doubleclick.net`/`www.googleadservices.com`/`www.googletagmanager.com`, `connect.facebook.net`/`www.facebook.com`/`www.instagram.com`/`www.linkedin.com`, `creditkey.com` (Melio BNPL), plus page infra (`calendly.com`, `accounts.melio.com`, `go.melio.com`, `help.melio.com`, `www.lifeatmelio.com`, `policies.google.com`, `schema.org`).

## How We Took It Apart

Three layered approaches, each hitting a different chokepoint:

1. **Static engine decode.** The engine's string table is a flat `On(n,t) = charCode XOR (t||214)` plus `Ct(n) = btoa(n)`. Single-steppable, inverts trivially; recovered event names, endpoint paths, and the full probe inventory from `results/melio-engine-47f20c4e.js`.
2. **Identity forge** (`cheq-identity.mjs`). Pre-seed `_cq_duid` and `_cq_suid` before load. The next `/ct` beacon shipped both **verbatim** (`duid=9.1796174470412.…`, `suid=9.1796174470412.…`); the server did **not** reissue them; still returned 200.
3. **Hyper-liberal sweep** (`cheq-sweep.mjs`). Hooked `JSON.stringify`, `btoa`/`atob`, `unescape`/`encodeURIComponent`, `TextEncoder`/`TextDecoder`, `Uint8Array`, `Math.random`, `document.cookie`, storage, XHR/fetch/beacon.

The `unescape` hook was the winner — it caught CHEQ building its own analytics event in plaintext. What stayed opaque: the `/mon` `e=` blob. We did **not** decrypt or reforge it; the fingerprint snapshot itself stays server-side. The static decode is where the real depth showed up: the engine is a ~20-entry automation-framework name list (`selenium`, `driver`, `webdriver` built as `"web"+j`, `phantom`, `nightmare`, `awesomium`, `geb`, `_WEBDRIVER_ELEM_CACHE`, `$chrome_asyncScriptInfo`, `wptagentGetInteractivePeriods`, `fSCInitialize`, `_Selenium_IDE_Recorder`), the classic ChromeDriver `$cdc_asdjflasutopfhvcZLmcfl_` marker plus a `/^cdc_[a-zA-Z0-9]{22}_(Array|Promise|Symbol)$/` sweep over the last 300 window keys, `__webdriver_script_f`/`__webdriver_script_func` with function-source capture, `domAutomation`/`domAutomationController`, and an explicit `Sequentum` check via `window.external.toString()`.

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

**The probe surface, decoded.** Beyond identity and verdict, the engine runs a broad fingerprint + anti-detect battery, each result emitted as a named signal:

- **Anti-hook / anti-debug:** `prepareStackTrace` walked 4 prototype levels; `console.debug` hook detection (`coae-s`/`clae-s`); `Function.prototype.toString.call(i.set)` native-code verification (`a.length>4096 || -1===a.indexOf(r)`); `Object.getPrototypeOf(h)!==Navigator.prototype`; `Proxy`/`Reflect.construct` tamper detection with a `null[0]()` trap; `elementFromPoint` descriptor check; `attachShadow` verification; `isTrusted` synthetic-event detection (`hida`).
- **Cross-realm GPU:** `new Worker(URL.createObjectURL(...))` + `OffscreenCanvas` runs WebGL fingerprinting **off the main thread** (`awgl`) — main-thread WebGL hooks won't see it. Plus `WEBGL_debug_renderer_info` `UNMASKED_VENDOR_WEBGL`/`UNMASKED_RENDERER_WEBGL` on the main thread.
- **Hardware/exotic:** full `getBattery()` enumeration; `userAgentData.getHighEntropyValues(["fullVersionList","brands","mobile","platformVersion","uaFullVersion","bitness","platform","wow64"…])`; `speechSynthesis.getVoices()` local-vs-remote; `OfflineAudioContext` analyser frequency data (AudioContext fingerprint); Windows-gated `FontFace`/`fonts.check("1px "+r)`; `mediaDevices.enumerateDevices()` with per-kind counters + native-name check; `matchMedia("(prefers-color-scheme: dark)")`/`(any-pointer: coarse)`; `maxTouchPoints`/`ontouchstart`.
- **Behavioral/biometric:** `pointerdown` + `isTrusted` + `pointerType==="mouse"` + `buttons>0` + `pressure` in `[0,1]` → **pointer-pressure biometric**; `pointerType==="touch"` routing; `clipboardData.getData("text/plain")` on `paste`/`copy`/`cut`; autofill detection via `input:-webkit-autofill` + `getComputedStyle(...).filter.match(/^grayscale\(.+\) brightness\((1)?.*\) contrast\(.+/)`; `visibilitychange`-gated deferred probe.
- **Anti-detect/VM:** `"brave" in f && Object.getPrototypeOf(f.brave).constructor.name==="Brave"`; `KVM` and `frida` strings surfaced in `melio-sweep.json`; `Vpn` flag in `melio-sniff.json` alongside the page's `__cf_bm` cookie.
- **Extension enumeration:** `var r="chrome-extension://"+n, e=new XMLHttpRequest; e.open("GET",r,!1); e.send(null); if(200===e.status)return t(1)` — **synchronous XHR probing of `chrome-extension://<id>`** as a generic installed-extension oracle (the one ID we saw extracted, `mhjfbmdgcfjbbpaeojofohoefgiehjai`, is Chrome's built-in PDF viewer; the mechanism probes any ID). Plus `navigator.plugins` name matching for `internal-pdf-viewer`/`internal-nacl-plugin`.
- **AI/LLM (WebMCP):** `c.LanguageDetector` with `availability()` + permissions-policy gating, and `t("LanguageModel")` presence — probing Chrome's on-device **Prompt API / Gemini Nano**. Almost no DFP vendor ships this yet.
- **DOM traps:** `MutationObserver` watching DOM mutations (XOR-decoded marker array); `srcdoc`/`contentWindow`/`v.top` cross-frame access; a deliberately permissive `sandbox="allow-forms allow-popups allow-same-origin allow-scripts allow-top-navigation allow-modals allow-popups-to-escape-sandbox"` iframe used as a probe surface.

## Quirks & Novelties

- **The verdict is client-observable.** CHEQ fires platform-side invalid-traffic events from the browser — well documented in ad-tech literature, less commonly seen as a red-team artifact.
- **`ch=cheq4ppc`** — a per-channel marker for paid-click enforcement.
- **XOR-214 + base64 engine obfuscation** — cheap to build, completely reversible by anyone who reads the bundle. The default key is literally `214`.
- **`device_id` ends in `R`** — a client-minted UUID generated by the page; the durable identity channel is still the cookie pair.
- **Two channels are separable.** Forge a clean identity → still classified invalid. Good for CHEQ (their classifier caught the headless browser), but it proves identity and behaviour aren't linked.
- **The `e=` token is genuinely server-issued** — the fingerprint snapshot lives there, not in the client. That's the one real control. But the named probe signals (`doc-cdc`, `awgl`, `hida`, …) are separable and structured, so "opaque blob" undersells how much of the verdict is legible.
- **WebGL-in-a-Worker (`awgl`)** — the single cleverest evasion countermeasure in the bundle: off-main-thread GPU fingerprinting defeats the usual `WebGLRenderingContext` hooks.
- **`chrome-extension://` sync-XHR oracle** — a generic installed-extension enumerator hiding in a "click-fraud tag."
- **On-device AI probes** — `LanguageModel`/`LanguageDetector` presence checks are a WebMCP-era fingerprint almost nobody else ships yet.
- **Pointer-pressure biometrics** — `pressure` on trusted mouse events is a real behavioral signal, not just cadence.

## Strengths, Weaknesses & Builder Takeaway

**Copy:**
- Server-issued opaque tokens (`tc`/`mon` hex blobs) for the fingerprint snapshot, with client cookies used only as *advisory* identity, never as proof.
- The breadth of the probe surface — automation-framework detection, anti-hook verification, off-main-thread WebGL, AudioContext, extension enumeration, pointer-pressure biometrics — is genuinely strong for a tag this size.
- Analytics plaintext build path — transparent to defenders auditing their own sensor.

**Avoid:**
- The XOR-214 + base64 obfuscation. Pure theatre.
- Ever trusting `_cq_duid` / `_cq_suid` as a bound identity. HMAC or nonce-bind them server-side.
- Firing the verdict from the browser. A patched sensor flips what gets signalled to the ad platform — fetch the verdict server-side instead.

**Honest boundary.** The `/mon` `e=` blob is server-issued; we did not decrypt/reforge it — the fingerprint snapshot stays server-side (unit-tested assertion only). A forged device cookie gives a fresh *identity*, not a clean *verdict*: CHEQ's classifier still saw a headless browser and signalled invalid traffic even with fresh identity. Network-layer signals (IP/ASN, TLS/JA3/JA4, HTTP/2 fingerprint, behavioral cadence, ad-click context) are untouched by cookie forgery, as in every other repo in this project. The hybrid attacker who both mints a clean cookie *and* patches the sensor is the interesting case — and it wasn't tested.

---

## Deep Static Bundle Teardown — 68 Decoded XOR Strings (`*.On(str, k)`)

### 1. Headline Discovery

The 165 KB bundle is not a bot-detection SDK in the classic sense — it's a **browser-automation fingerprinting engine** whose primary target is the *agentic* browser stack (Playwright, Puppeteer, Stagehand, Codex, Manus, Perplexity, Genspark, Claude-for-Chrome, Nanobrowser). The 31 emitter tags (`doc-cdc`, `doc-wsf`, `doc-wae`, `doc-asi`, `wde`, `hida`, `bfs`, `pca-2`, `tm`, `md`, `k`, `c`, `hf`, `pf`, `prom`, `cls-scrt`) map one-to-one onto a detection taxonomy that is *explicitly* keyed to AI-agent DOM artifacts, not just Selenium.

### 2. Exact Unpacked Mechanics

| Layer | Evidence | Mechanism |
|---|---|---|
| **Obfuscation** | `E([102,114,...],3)` byte-array + per-string XOR key (`k:1`, `k:5`, `k:7`, `k:9`, `k:20`, `k:22`, `k:31`, `k:33`, `k:60`, `k:95`) | Custom string table, ~95 distinct keys, decoded at runtime via `String.fromCharCode(n[e]-t)` |
| **Probe transport** | `new XMLHttpRequest; o.open("GET", a, !0)` at pos 18987; `chrome-extension://` + `n` at pos 84386 | Extension-presence probe: synchronous `GET` to `chrome-extension://<id>/...`, `200` ⇒ installed |
| **Extension IDs hardcoded** | `ghbmnnjooekpmoecnnnilnnbdlolhkhi/page_embed_script.js` (Google Docs Offline), `fcoeoabgfenejglbffodgkkbkcdhcgfn` (Claude for Chrome), `imbddededgmcgfhfpcjmijokokekbkal/icon-32.png` (Nanobrowser) | Allowlist of "known-good" extensions; anything else in `chrome-extension://` script/link/iframe tags is exfiltrated via `Fr()` |
| **WebDriver surface** | `__webdriver_script_f`, `__$webdriverAsyncExecutor`, `$\w+_asyncScriptInfo`, `$cdc_asdjflasutopfhvcZLmcfl_`, `_WEBDRIVER_ELEM_CACHE`, `$chrome_asyncScriptInfo` | Classic CDC + async-executor + script-fn probes, each tagged `doc-cdc`/`doc-wsf`/`doc-wae`/`doc-asi` |
| **Agent-stack probes** | `__pwInitScripts`, `__playwright_snapshot_streamer`, `playwright-highlight-container`, `__stagehandV3__`, `__stagehandV3Injected`, `__stagehand__`, `__stagehandInjected`, `__stagehandLocatorScripts`, `processAllOfDom`, `processDom`, `waitForDomSettle`, `codex-agent-overlay-root`, `codex-browser-sidebar-comments-root`, `manus-action-mask-host`, `[id^="manus-action-mask"]`, `[id^="pplx-agent"]`, `[id^="pplx-icon"]`, `browser-operator-animation`, `-opera-shader`, `genspark`, `ModelContext`, `WebMCPEvent` | Direct DOM/global probes for Playwright, Stagehand v3, Codex, Manus, Perplexity, Genspark, Opera's AI sidebar |
| **Native-hook integrity** | `Reflect.construct.toString().match("native code")`, `Promise` wrapped in `Proxy` with `construct` trap, `prepareStackTrace` walk over 4 prototype levels, `null[0]()` stack-poisoning trick | Detects monkey-patched `Promise`, `Reflect.construct`, `Error.prepareStackTrace`; emits `prom` / `cls-scrt` / `e_st` |
| **Trusted-event forensics** | `n.isTrusted`, `pointerdown` + `pointerType==="mouse"` + `buttons>0` + `pressure` in `[0,1]`, `hf`/`pf` tags | Distinguishes synthetic `dispatchEvent` from real pointer input |
| **Honeypot DOM** | `style.opacity="0.01"`, `position:absolute`, `zIndex=-1*(1e3-a)`, `width:54px`, `height:...`; `M("hida",{it:n.isTrusted,st:...})` | Two invisible elements injected; any interaction ⇒ `hida` with `isTrusted` + computed `opacity`/`zIndex` |
| **Shadow-DOM walker** | `r[0].shadowRoot.querySelector(t)`, `childNodes.length>=1` ⇒ `M("bfs",{val:...})` | Recursive shadow-root probe, 100 ms retry loop |
| **Fixed-overlay detector** | `position:\s*fixed` + `pointer-events:\s*none` + `z-index:\s*[-\d]+` + `opacity:\s*[\d.]+` ⇒ `M("pca-2")` | Catches agent "action mask" overlays (Manus, Codex, Perplexity) by CSS signature |
| **Fingerprint surface** | `userAgentData.brands`, `getHighEntropyValues(["fullVersionList","brands","mobile","platformVersion","uaFullVersion","bitness"])`, `OffscreenCanvas(1,1).getContext("webgl")` + `WEBGL_debug_renderer_info`, `SHADING_LANGUAGE_VERSION`, `MAX_TEXTURE_SIZE`, `MAX_CUBE_MAP_TEXTURE_SIZE`, `MAX_RENDERBUFFER_SIZE`, `speechSynthesis.getVoices()` + `localService`, `getBattery()`, `enumerateDevices()` (name must be `"bound reportBlock"`), `OfflineAudioContext(1,1,44100).createAnalyser()` | Full CreepJS-class fingerprint, plus audio-context and speech-voice enumeration |
| **Anti-tamper on `enumerateDevices`** | `String(t.mediaDevices.enumerateDevices.name) !== "bound reportBlock"` | Detects re-bound `enumerateDevices` (common in stealth patches) |
| **Brave detection** | `"brave" in f && Object.getPrototypeOf(f.brave).constructor.name === "Brave" && g.jn(f.brave["isBrave"])` | Brave-specific fingerprint |
| **1Password probe** | `" method while 1Password is enabled"` | Detects 1Password's `Object.defineProperty` shim on `window` |
| **reCAPTCHA / Geetest hooks** | `__cmRecaptcha2InterceptorInstalled`, `grecaptcha`, `initGeetest`, `initGeetest4` | Detects CAPTCHA-solver interposers |
| **Stack-trace regexes** | `(?:^|\n)\s*at (?:[^\s()]+\.)?deepestHitAt\s*\(`, `playwright|puppeteer|selenium|webdriver|cypress|stagehand`, `at\scallFunction\s\(<anonymous\|us...` | Playwright's `deepestHitAt` is a smoking gun; the alternation is a single regex |
| **Global-listener sentinel** | `^__[A-Za-z0-9_$-]{1,128}_global_listeners_check__(?![\s\S])` | Detects injected listener-audit globals |
| **Extension-allowlist regex** | `^(chrome\|moz)-extension:\/\/` over `script`, `link`, `iframe` tags | Enumerates all extension-injected resources |
| **Beacon** | `POST` with `withCredentials=!0`, `Content-Type: u`, `timeout=15e4` (150 s) | Standard CORS beacon; `unload` excluded from `cp` |
| **Worker bootstrap** | `b.Blob && b.Worker` + `"Google Inc."===g.Un()` gate | Worker only spawned on Chrome-branded UA |
| **`external` probe** | `/Sequentum/.test(n.toString())` | Sequentum scraper detection |
| **CEF / Electron** | `cefQuery`, `getWebContentsId`, `webview`, `-electron-corner-smoothing`, `codex-browser-sidebar-comments-root` | Electron/CEF host detection |
| **Phantom / Nightmare / Awesomium** | `phantom`, `_phantom`, `callPhantom`, `nightmare`, `_selenium`, `callSelenium`, `_selenium_IDE_Recorder`, `domAutomation`, `domAutomationController`, `_WEBDRIVER_ELEM_CACHE`, `wptagentGetInteractivePeriods`, `fSCInitialize`, `geb`, `awesomium` | Legacy automation-framework globals |
| **`muse-hatch`** | decoded string | Unknown vendor tag — likely a custom agent harness |
| **`vorlon`** | decoded string | Vorlon.js remote-debug probe |
| **`glc`** | decoded string | Unknown — possibly "Google Local Client" or a custom tag |

### 3. Killer Quirks & Novelties

- **`null[0]()` as a stack oracle.** The bundle deliberately throws inside a `try` to harvest `n.stack`, then regex-tests it for `deepestHitAt`, `waitForPredicate`, `callFunction (<anonymous`, `playwright`, `puppeteer`, `stagehand`. This is the cleanest Playwright detector I've seen in a commercial bundle — it doesn't look for globals, it looks for the *call-stack shape* of Playwright's injected scripts.
- **`Promise` is replaced with a `Proxy` whose `construct` trap poisons the stack.** Any code that constructs a `Promise` inside a hooked context gets a stack containing `null[0]()` — which the bundle then inspects. This is a *self-inflicted* stack-poisoning honeypot: legitimate code never sees it, but automation frameworks that wrap `Promise` do.
- **`prepareStackTrace` is walked across 4 prototype levels** (`for(var n=Error,t=0;n&&t<4;t++)`) and flagged if it's a non-native accessor. This catches Puppeteer's `Error.prepareStackTrace` override and Playwright's `stackTrace` shim.
- **`enumerateDevices.name` must equal `"bound reportBlock"`.** This is a *very* specific anti-stealth check — most stealth patches re-bind `enumerateDevices` and lose the native name. The bundle treats any deviation as a fingerprint.
- **The honeypot uses `opacity: 0.01`, not `0`.** `0.01` is still hit-testable by `elementFromPoint` and by real pointer events, but invisible to the eye. Combined with `zIndex: -1*(1e3-a)` (so the two elements stack at `-1000` and `-999`), it's a clean two-element trap.
- **`pca-2` is a CSS-signature detector for agent overlays.** It matches `position:fixed` + `pointer-events:none` + `z-index` + `opacity` on any `DIV` — which is exactly the shape of Manus's `manus-action-mask-host`, Codex's `codex-agent-overlay-root`, and Perplexity's `pplx-agent` mask. The bundle doesn't need to know the vendor; it just needs the CSS.
- **`chrome-extension://` allowlist is hardcoded to three IDs** (Google Docs Offline, Claude for Chrome, Nanobrowser). Any *other* extension injecting a `script`/`link`/`iframe` is exfiltrated via `Fr()`. This is a supply-chain fingerprint: it tells the vendor which AI extensions the user has installed.
- **`speechSynthesis.getVoices()` + `localService` filter** is a classic headless tell — headless Chrome returns zero voices or only remote ones. The `80==o.lr()&&!e` branch is a version-specific fallback.
- **`OfflineAudioContext(1,1,44100).createAnalyser()` + `getFloatFrequencyData`** — audio fingerprint, but the check is `f.ii(t).length>1`, i.e. "does the analyser return more than one non-zero bin?" A patched audio context returns a flat array.
- **`getBattery()` is enumerated with `__proto__.hasOwnProperty`** — a defensive walk that survives `BatteryManager` prototype tampering.
- **`"Google Inc."===g.Un()`** gates the Worker spawn — the bundle only runs its Worker-based probe on Chrome-branded UAs, avoiding false positives on Firefox/Safari.
- **`muse-hatch` and `vorlon`** are the two decoded strings I can't place — likely internal codenames for a customer-specific agent harness and a legacy debug tool.

### 4. Builder Takeaway (Copy vs. Avoid)

**Copy:**
- **Stack-shape detection over
stack-string matching.** CHEQ walks `Error().stack` frames and checks for `stackTrace` shims rather than grepping for vendor names — resilient to renaming.
- **Two-element honeypot with `opacity: 0.01` + negative z-index.** Cheap, hit-testable, invisible; catches `elementFromPoint`-based automation and overlay injectors.
- **CSS-signature matching (`pca-2`) instead of vendor allowlists.** Detect agent overlays by shape (`position:fixed` + `pointer-events:none` + `z-index` + `opacity`), not by known DOM IDs — future-proof against rebrands.
- **Native-name assertions on patched APIs** (`enumerateDevices.name === "bound reportBlock"`). One-line, high-signal stealth detector.
- **Brand-gated probes** (`"Google Inc."===g.Un()` before Worker spawn) to avoid cross-browser false positives.

**Avoid:**
- **Hardcoded extension allowlists** (three `chrome-extension://` IDs). Brittle, privacy-hostile, and leaks installed-extension inventory — a supply-chain fingerprint you don't want to own.
- **Version-pinned fallbacks** (`80==o.lr()&&!e`) that rot on every Chrome release.
- **Opaque internal codenames** (`muse-hatch`, `vorlon`) shipped in production bundles — unmaintainable and a reverse-engineering gift.
- **Audio-context bin-count heuristics** (`f.ii(t).length>1`) — trivially spoofed and noisy on legitimate patched environments.

**Bottom line:** CHEQ's edge is *shape-based* detection — stack frames, CSS signatures, native function names, prototype walks — layered over a small honeypot. The weakness is the same as its strength: hardcoded allowlists and version gates that age badly. Steal the shape-matching discipline; leave the extension inventory and codename archaeology behind.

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
- **Deep static RE companion (2026-12-05):** [`DEEP_STATIC_RE_2026_12_05.md`](DEEP_STATIC_RE_2026_12_05.md)
