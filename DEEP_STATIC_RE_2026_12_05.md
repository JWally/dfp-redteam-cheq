# Deep Static Bundle Teardown (2026-12-05)

> Companion static-RE pass over the local production JS/WASM bundles captured in this repository. Back to [README.md](README.md) · [Field Atlas](https://github.com/JWally/dfp-redteam-index/blob/main/guides/DEEP_BUNDLE_TEARDOWNS.md).

# Deep Static RE Teardown — `03_cheq_melio`

## 1. Headline Discovery

The 165 KB bundle is not a bot-detection SDK in the classic sense — it's a **browser-automation fingerprinting engine** whose primary target is the *agentic* browser stack (Playwright, Puppeteer, Stagehand, Codex, Manus, Perplexity, Genspark, Claude-for-Chrome, Nanobrowser). The 31 emitter tags (`doc-cdc`, `doc-wsf`, `doc-wae`, `doc-asi`, `wde`, `hida`, `bfs`, `pca-2`, `tm`, `md`, `k`, `c`, `hf`, `pf`, `prom`, `cls-scrt`) map one-to-one onto a detection taxonomy that is *explicitly* keyed to AI-agent DOM artifacts, not just Selenium.

## 2. Exact Unpacked Mechanics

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

## 3. Killer Quirks & Novelties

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

## 4. Builder Takeaway (Copy vs. Avoid)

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
