# Glasshouse

A free, client-side privacy and network diagnostic tool. It shows visitors exactly what their browser and internet connection already reveal to every site they visit — IP address, location, ISP, VPN/proxy and datacenter detection, WebRTC IP-leak exposure, browser/device fingerprint, and privacy signals — all computed and displayed directly in the browser, with no backend, no account, and nothing stored or logged.

**Live site:** https://glass-house-zeta.vercel.app/

## Features

- **IP & location lookup** — public IP, city/region/country, coordinates, timezone, via a chain of free public APIs with automatic fallback.
- **Network info** — ISP, organization, ASN, VPN/proxy detection, datacenter-hosting detection, connection type/speed (where the browser exposes it), IPv6 reachability.
- **Device & browser fingerprint** — user agent, platform, screen, color depth, language.
- **WebRTC leak check** — detects IP addresses a browser exposes via WebRTC, which can bypass an active VPN.
- **Privacy signals** — IP/system timezone consistency, Do Not Track, Global Privacy Control, best-effort ad/tracker-blocker detection.
- **Canvas fingerprint** — illustrative rendering-based fingerprint (no comparison database kept).
- **Precise GPS location** — opt-in only, behind the browser's native permission prompt; reverse-geocoded via OpenStreetMap.
- **Save report as PDF** — via the browser's native print-to-PDF (no bundled PDF library).
- **FAQ page** — 23 question/answer pairs covering exactly what each check does, its accuracy, and its limitations.

## Stack

Plain HTML, CSS, and vanilla JavaScript. No framework, no build step, no dependencies, no bundler. These files make up the app:

```
index.html   — main tool page + structured data (WebApplication JSON-LD)
faq.html     — FAQ page + structured data (FAQPage JSON-LD)
app.js       — all client-side logic for index.html
theme.js     — light/dark theme toggle, shared by both pages
styles.css   — all styling, including the print stylesheet
```

Plus SEO/crawl files:

```
robots.txt   — allows all crawlers, including AI agents (GPTBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot, etc.)
sitemap.xml  — lists both pages
llms.txt     — plain-language site summary for LLM-based agents/answer engines
```

## Privacy & security posture

- No cookies, no analytics, no backend, no database. Every check is a direct browser-to-API call.
- Strict `Content-Security-Policy` on both pages (default-deny; only the exact third-party hosts the page actually calls are allowed). Inline scripts are locked down via `script-src` hashes — no `unsafe-inline`, no `unsafe-eval`.
- The ad/tracker-blocker check never executes third-party code — it uses a `no-cors` network probe instead of loading a real ad script.
- All third-party data is inserted into the DOM via `textContent`, not `innerHTML`.

Since the CSP is delivered via a `<meta>` tag, a couple of directives that only work as real HTTP headers (`frame-ancestors`, `X-Frame-Options`, `Permissions-Policy`, HSTS) aren't set. If you move to a host that lets you configure custom response headers (Vercel `vercel.json`, Netlify `_headers`, Cloudflare Pages `_headers`), it's worth adding those for defense-in-depth — the meta CSP already covers script/style/font/connect/img restrictions.

## SEO / AI-search setup

- Keyword-targeted titles and meta descriptions on both pages.
- `canonical` and Open Graph / Twitter Card tags on both pages, pointing at the live URL.
- `WebApplication` structured data on the home page, `FAQPage` structured data on the FAQ page (the FAQ schema is generated directly from the visible Q&A content, so it can't drift out of sync — see `Regenerating structured data` below).
- `robots.txt` explicitly allows major AI crawlers (GPTBot, ChatGPT-User, OAI-SearchBot, ClaudeBot, anthropic-ai, PerplexityBot, Google-Extended, CCBot, Bytespider) in addition to `*`, so the site is eligible to be indexed and cited by chat/AI-search products, not just classic Google Search.
- `llms.txt` gives LLM-based agents a short, direct summary of what the site is and the facts worth citing.

**If you ever change the domain** (custom domain, different host), update the URL in these places:
- `index.html`: `<link rel="canonical">`, `<meta property="og:url">`, and the `url` field inside the `WebApplication` JSON-LD — then recompute that script's CSP hash (see below), since changing its content invalidates the old hash.
- `faq.html`: `<link rel="canonical">`, `<meta property="og:url">`.
- `robots.txt`: the `Sitemap:` line.
- `sitemap.xml`: both `<loc>` entries.
- `llms.txt`: both links.

### Regenerating structured data / CSP hashes

The FAQ's structured data is generated from the live HTML so it can't drift from the visible Q&A content:

```bash
node gen_faq_jsonld.js faq.html   # not included in the repo; ask if you need it regenerated
```

Because both pages use CSP script hashes instead of `unsafe-inline`, any edit to the JSON-LD content (e.g. a new canonical URL) requires recomputing that exact `<script>` block's SHA-256 and updating the `script-src` value in the page's CSP meta tag, or the browser will silently refuse to run/parse it.

## Monetization note

You mentioned monetizing via display ads (e.g. Google AdSense). Two things worth knowing before investing further in traffic:

1. Ad networks generally review the exact domain/subdomain you submit. Free platform subdomains (`*.vercel.app`, `*.netlify.app`, `*.github.io`) are not banned by AdSense policy, but approval odds and trust signals are typically better with a custom domain, since free subdomains are shared infrastructure used by many low-quality sites.
2. Once you have an AdSense (or other network) account, you'll need an `ads.txt` file at the domain root with your real publisher ID — this repo intentionally doesn't include a placeholder one, since a fabricated ID would just be wrong. Ask and it can be added once you have the real value.

## Local development

No build step. Serve the three files with any static file server and open `index.html`:

```bash
python -m http.server 8080
# then open http://localhost:8080/index.html
```

## Known limitations

See the FAQ page for the full list with explanations — highlights: IP-based location is city-level at best; VPN/hosting detection depends on which upstream API answered; the ad-blocker check and canvas fingerprint are explicitly best-effort/illustrative, not certified results; several device signals (connection type/speed) are Chromium-only.
