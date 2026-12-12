# PhishGuard

**[Live Demo](https://phishguard-dwy.pages.dev/)**

PhishGuard helps people inspect suspicious links, messages, recruitment offers, and QR images before opening a destination or acting on a request. The website and Chrome/Edge extension run deterministic checks locally and explain the evidence they show.

![PhishGuard homepage with its animated shield and inspection tools](docs/screenshots/home.png)

| Tool | What it examines |
| --- | --- |
| URL scanner | Registrable domain, exact brand-domain placement, Unicode and ASCII hostname forms, contextual resemblance, structural indicators, and an optional comparison with an expected address |
| Message analyser | Direct requests for confidential information, explicit urgent payment instructions, contextual language, and embedded web links |
| Job scam analyser | Upfront fees, requests for credentials, claimed employer relationships, and application links |
| QR scanner | Web links and categories such as payment, contact, Wi-Fi, and authentication in local PNG or JPEG images |
| Chrome and Edge extension | A pasted URL or the current tab's URL when requested |

[URL inspection](docs/screenshots/url.png) | [Address comparison](docs/screenshots/comparison.png) | [QR categories](docs/screenshots/qr.png) | [Extension popup](docs/screenshots/extension.png)

## Run locally

Use Node.js 24 and npm 11. Building the unpacked extension also requires Python 3.12 with the Windows Python launcher.

```powershell
npm.cmd ci --ignore-scripts --no-audit --no-fund
npm.cmd run build
npm.cmd run preview -- --port 4173 --strictPort
```

Open `http://127.0.0.1:4173/` and select **Start inspecting**. Try `https://support.paypal.com.accounts.example.org/` as an inert input. The highlighted registrable domain is `example.org`. Open **Compare with an expected address** and enter `https://www.paypal.com/` as an inert reference. The comparison shows the registrable domain, exact hostname, scheme, port, and origin. A match cannot verify either address or its operator.

For the extension, run `npm.cmd run build:extension`. In Chrome or Edge, open **Extensions**, enable **Developer mode**, and select **Load unpacked** with `build/extension`. This is a local installation workflow.

```powershell
npm.cmd test
npm.cmd run typecheck
npm.cmd run test:browser
```

## Architecture and security

The static website uses TypeScript, Vite, browser APIs, and a Web Worker for QR decoding. The homepage loads inspection code when a tool opens. URL checks share the same parser, Public Suffix List, Unicode tables, registry, and decision policy across the site and extension.

```mermaid
flowchart LR
    A["Pasted URL or user-authorized active-tab URL"] --> B["Shared URL inspection"]
    M["Pasted message or job offer"] --> N["Contextual checks and extracted links"] --> B
    Q["Chosen QR image"] --> W["Bounded local decoding worker"] --> B
    B --> X["Domain, evidence, check coverage, and next steps"]
```

Scans use temporary browser memory. The application never navigates to submitted destinations automatically. The public site blocks outbound connections through its content security policy. The extension uses `activeTab`. It has no browsing-history permission or background collector. *Clear*, switching tools, and page exit discard current scan state.

## What an assessment means

Findings are indicators to verify. No result establishes that a site, sender, or job is legitimate. The public release uses local rules and omits external reputation and experimental models. Detection remains limited for ordinary-looking malicious addresses and compromised legitimate sites. See the [architecture, prior evaluation, and limitations](docs/PORTFOLIO.md).

See the [publication and hosting guide](docs/PUBLICATION.md) and [third-party licences and attribution](public/third-party-notices.txt). The owner's original code is marked `UNLICENSED`. Third-party components retain their respective licences.
