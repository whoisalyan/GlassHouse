# Glasshouse

A free, client-side privacy and network diagnostic tool. It shows visitors exactly what their browser and internet connection already reveal to every site they visit — IP address, location, ISP, VPN/proxy and datacenter detection, WebRTC IP-leak exposure, browser/device fingerprint, and privacy signals — all computed and displayed directly in the browser, with no backend, no account, and nothing stored or logged.

**Live site:** https://glass-house-zeta.vercel.app/

## Features

### Home page
- **IP & location lookup** — public IP, city/region/country, coordinates, timezone, via a chain of free public APIs with automatic fallback.
- **Network info** — ISP, organization, ASN, VPN/proxy detection, datacenter-hosting detection, connection type/speed (where the browser exposes it), IPv6 reachability.
- **Device & browser fingerprint** — user agent, platform, screen, color depth, language.
- **WebRTC leak check** — queries three independent public STUN servers (so one blocked/rate-limited provider can't hide a real leak) and categorizes every address found as public, local-exposed, local-masked (mDNS), or relay.
- **Privacy Score** — a 0-100 number combining WebRTC leak status, ad/tracker-blocker detection, Global Privacy Control, Do Not Track, and VPN/hosting anonymization into one weighted, explained score. Not a measure of "are you using a VPN" — a measure of passive tracking exposure.
- **Privacy signals** — IP/system timezone consistency, Do Not Track, Global Privacy Control, best-effort ad/tracker-blocker detection.
- **Canvas fingerprint** — illustrative rendering-based fingerprint (no comparison database kept).
- **Precise GPS location** — opt-in only, behind the browser's native permission prompt; reverse-geocoded via OpenStreetMap.
- **Save report as PDF** — via the browser's native print-to-PDF (no bundled PDF library).

### Tools page

12 utilities in three categories:

**Passwords & credentials**
- **Password generator & strength checker** — `crypto.getRandomValues()`-based generator (not `Math.random()`) with configurable length/character sets, plus a custom rule-based strength estimate (entropy + common-password/sequence/repeat penalties). Nothing typed or generated ever leaves the tab.
- **Pwned Password checker** — k-anonymity check against HaveIBeenPwned's free, key-less, CORS-enabled range API. Password is SHA-1 hashed in-browser; only a 5-character hash prefix is ever sent.
- **Hash generator & checksum verifier** — SHA-1/256/384/512 of pasted text or a local file via native `crypto.subtle.digest()`. No MD5 (deliberately — no bundled implementation for a legacy algorithm the browser doesn't provide natively). Zero network calls.

**Site & header security**
- **Security headers analyzer** — fetches a user-provided URL and reports `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, and more. Honestly labeled: most sites will show as unreadable, since CORS only exposes headers a server explicitly lists via `Access-Control-Expose-Headers` — this is disclosed in the UI, not hidden.
- **CSP builder & analyzer** — paste a policy to flag `unsafe-inline`/`unsafe-eval`/wildcard sources and missing directives, or build one from common directives. Zero network calls; explicitly notes it can't verify real server behavior.
- **JWT decoder & inspector** — decodes header/payload, flags `alg: none` and expired/missing `exp`. Explicitly labeled as decode-only — never verifies the signature. Zero network calls.

**Network & domain**
- **Domain / IP lookup** — the same free, key-less, CORS-enabled registry (`ipwho.is`) used for the home page's self-lookup, applied to any domain or IP you enter.
- **Email / domain security checker** — SPF, DMARC, MX, and optional-selector DKIM lookups via the same DNS-over-HTTPS technique as the resolver check below (shared, type-parametrized helper functions).
- **DNS-over-HTTPS resolver check** — queries Cloudflare's and Google's public DoH resolvers for a hostname and compares answers. Explicitly labeled as *not* a DNS leak test (a real one needs a backend logging which resolver queried it — not possible from a static, backend-less site).
- **CIDR / subnet calculator** — network/broadcast address, subnet mask, usable host range from an IP/prefix. Pure arithmetic, zero network calls.
- **URL / phishing heuristic inspector** — flags raw-IP hosts, punycode/homograph domains, disguised userinfo (`@`) tricks, known shorteners, and more. Explicitly framed as signals to review, not a verdict.
- **Local network service scanner** — opt-in, consent-gated probe of a user-specified subnet/port range for responding web services. Because the site is served over HTTPS, this is blocked by browser mixed-content protection in the vast majority of real-world cases — the tool detects and discloses that outcome rather than presenting a false "empty network" result.

### FAQ page
- **39 question/answer pairs** covering exactly what each check and tool does, its accuracy, and its limitations — including honest answers about the security-headers CORS limitation, the DoH check's scope, why the network scanner is expected to show "blocked" on this HTTPS site, and the caveats for the 7 tools added after the first round (Pwned Password checker, hash generator, JWT decoder, email/domain security checker, CIDR calculator, URL inspector, CSP analyzer).

## Stack

Plain HTML, CSS, and vanilla JavaScript. No framework, no build step, no dependencies, no bundler. These files make up the app:

```
index.html   — main tool page + structured data (WebApplication JSON-LD)
tools.html   — password generator, security headers analyzer, domain/IP lookup, DoH check, network scanner + structured data (ItemList JSON-LD)
faq.html     — FAQ page + structured data (FAQPage JSON-LD)
app.js       — all client-side logic for index.html
tools.js     — all client-side logic for tools.html
theme.js     — light/dark theme toggle, shared by all three pages
styles.css   — all styling, including the print stylesheet
```

Plus SEO/crawl files:

```
robots.txt   — allows all crawlers, including AI agents (GPTBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot, etc.)
sitemap.xml  — lists all three pages
llms.txt     — plain-language site summary for LLM-based agents/answer engines
```

## Privacy & security posture

- No cookies, no analytics, no backend, no database. Every check is a direct browser-to-API call.
- Strict `Content-Security-Policy` on all three pages (default-deny; only the exact third-party hosts each page actually calls are allowed). Inline scripts are locked down via `script-src` hashes — no `unsafe-inline`, no `unsafe-eval`.
- The ad/tracker-blocker check never executes third-party code — it uses a `no-cors` network probe instead of loading a real ad script.
- All third-party data is inserted into the DOM via `textContent`, not `innerHTML` (the only `innerHTML` uses in `tools.js` are for static, hardcoded disclosure text with zero interpolated values — never user input or network responses).
- **`tools.html`'s `connect-src` is intentionally broader** (`https: http:` — any origin) than `index.html`/`faq.html`'s tight per-host allowlist. This is a deliberate, scoped trade-off, not an oversight: the Security Headers Analyzer, Domain/IP Lookup, DNS resolver check, and Network Scanner all exist specifically to reach arbitrary, user-specified targets that can't be known in advance, so they can't be constrained to a fixed host list the way the home page's fixed set of lookup APIs can. `default-src 'none'`, `script-src` (still hash-locked, no `unsafe-inline`/`unsafe-eval`), `style-src`, `font-src`, `img-src`, `form-action`, and `base-uri` all stay just as strict on that page as the other two.
- The Local Network Service Scanner only ever contacts addresses inside the subnet range the visitor explicitly enters and only runs on an explicit "Start scan" click — and on this HTTPS-served site, browser mixed-content protection blocks virtually all of its outbound requests by design, which the tool detects and discloses rather than hiding.
- The password generator uses `crypto.getRandomValues()` with rejection sampling (not `Math.random()`), and neither the generator nor the strength checker ever sends a password anywhere.

Since the CSP is delivered via a `<meta>` tag, a couple of directives that only work as real HTTP headers (`frame-ancestors`, `X-Frame-Options`, `Permissions-Policy`, HSTS) aren't set. If you move to a host that lets you configure custom response headers (Vercel `vercel.json`, Netlify `_headers`, Cloudflare Pages `_headers`), it's worth adding those for defense-in-depth — the meta CSP already covers script/style/font/connect/img restrictions.

## SEO / AI-search setup

- Keyword-targeted titles and meta descriptions on all three pages.
- `canonical` and Open Graph / Twitter Card tags on all three pages, pointing at the live URL.
- `WebApplication` structured data on the home page, `ItemList`/`SoftwareApplication` structured data on the Tools page, `FAQPage` structured data on the FAQ page (the FAQ schema is generated directly from the visible Q&A content, so it can't drift out of sync — see `Regenerating structured data` below).
- `robots.txt` explicitly allows major AI crawlers (GPTBot, ChatGPT-User, OAI-SearchBot, ClaudeBot, anthropic-ai, Claude-User, PerplexityBot, Perplexity-User, Google-Extended, CCBot, Bytespider) in addition to `*`, with a blanket `Allow: /` that covers every page including `tools.html` — so the site is eligible to be indexed and cited by chat/AI-search products, not just classic Google Search.
- `llms.txt` gives LLM-based agents a short, direct summary of what the site is and the facts worth citing, including the new Tools page and Privacy Score.
- Cross-linking: every page's nav links to the other two (home ↔ Tools ↔ FAQ), and the Privacy Score panel deep-links to its FAQ answer (`faq.html#privacy-score`) — internal links search engines can follow to discover and rank all three pages as one connected site rather than isolated pages.

**If you ever change the domain** (custom domain, different host), update the URL in these places:
- `index.html`: `<link rel="canonical">`, `<meta property="og:url">`, and the `url` field inside the `WebApplication` JSON-LD — then recompute that script's CSP hash (see below), since changing its content invalidates the old hash.
- `tools.html`: `<link rel="canonical">`, `<meta property="og:url">`, and the `url` field inside the `ItemList` JSON-LD — then recompute that script's CSP hash.
- `faq.html`: `<link rel="canonical">`, `<meta property="og:url">`.
- `robots.txt`: the `Sitemap:` line.
- `sitemap.xml`: all three `<loc>` entries.
- `llms.txt`: all three links.

### Regenerating structured data / CSP hashes

The FAQ's structured data is generated from the live HTML so it can't drift from the visible Q&A content:

```bash
node gen_faq_jsonld.js faq.html   # not included in the repo; ask if you need it regenerated
```

Because all three pages use CSP script hashes instead of `unsafe-inline`, any edit to an inline `<script>` block's content (the theme-init snippet, the gtag config, or a page's JSON-LD — e.g. a new canonical URL) requires recomputing that exact block's SHA-256 and updating the `script-src` value in that page's CSP meta tag, or the browser will silently refuse to run/parse it. A one-off Node snippet does this reliably:

```js
const crypto = require('crypto');
console.log('sha256-' + crypto.createHash('sha256').update(scriptContent, 'utf8').digest('base64'));
```

where `scriptContent` is the exact text between `<script>` and `</script>`, byte-for-byte. The theme-init and gtag-config blocks are byte-identical across all three pages, so they always share the same two hashes — only the JSON-LD hash differs per page.

## Monetization note

You mentioned monetizing via display ads (e.g. Google AdSense). Two things worth knowing before investing further in traffic:

1. Ad networks generally review the exact domain/subdomain you submit. Free platform subdomains (`*.vercel.app`, `*.netlify.app`, `*.github.io`) are not banned by AdSense policy, but approval odds and trust signals are typically better with a custom domain, since free subdomains are shared infrastructure used by many low-quality sites.
2. Once you have an AdSense (or other network) account, you'll need an `ads.txt` file at the domain root with your real publisher ID — this repo intentionally doesn't include a placeholder one, since a fabricated ID would just be wrong. Ask and it can be added once you have the real value.

## Local development

No build step. Serve the files with any static file server and open `index.html`:

```bash
python -m http.server 8080
# then open http://localhost:8080/index.html
```

Note: the Local Network Service Scanner on `tools.html` only has a real chance of reaching anything when served over plain HTTP (as `python -m http.server` does) — over HTTPS (the production deployment), browser mixed-content protection blocks it by design, which is expected and disclosed in the tool itself.

## Known limitations

See the FAQ page for the full list with explanations. Home page highlights: IP-based location is city-level at best; VPN/hosting detection depends on which upstream API answered; the ad-blocker check and canvas fingerprint are explicitly best-effort/illustrative, not certified results; several device signals (connection type/speed) are Chromium-only.

Tools page highlights: the Security Headers Analyzer can only read a header when the target server both allows CORS *and* explicitly exposes that header via `Access-Control-Expose-Headers` — true for very few sites, so "not readable" is the expected common case, not a broken feature. The DNS-over-HTTPS resolver check is explicitly not a DNS leak test (a real one needs backend logging this static site doesn't have). The Local Network Service Scanner is blocked by mixed-content protection on the production HTTPS deployment for virtually all visitors; the tool detects and states this rather than presenting a misleading "nothing found" result. The password strength checker is a custom entropy-based heuristic, not the third-party zxcvbn library.
