# Portfolio notes

## Architecture and privacy

The static homepage introduces the toolkit and runs an authored SVG animation. The inspection workspace uses URL fragments for tool navigation and loads the shared scanner code when a tool opens. Switching tools or returning home clears current inputs and results.

```mermaid
flowchart LR
  URL["Entered URL or explicit active-tab snapshot"] --> Scan["Shared URL engine"]
  Text["Pasted message or job offer"] --> Rules["Contextual text checks"] --> Scan
  Image["Local QR image"] --> Decode["Bounded QR worker"] --> Scan
  Scan --> Result["Domain, findings, coverage and next steps"]
```

- `src/engine/url.ts` parses HTTP(S) addresses, rejects ambiguous syntax and extracts the registrable domain using the Public Suffix List, including private boundaries. `src/engine/brand.ts` and `src/engine/unicode.ts` use a bounded brand registry and Unicode 16 tables. `src/engine/policy.ts` preserves strong evidence and reports incomplete checks. Exact brand-domain placement in subdomain labels and references in a path or query are shown as structural facts. Those observations alone do not change the warning policy.
- `src/message/index.ts` and `src/recruitment/index.ts` inspect language and embedded links. Compare “Send me your OTP immediately” with “Never share your OTP.” For a URL example, compare `https://paypal.com.accounts.example.org/` with `https://example.org/paypal.com/`. Both are inert inspection inputs. The recruitment analyser masks embedded URLs in the prose before checking requests and inspects those addresses separately.
- `src/engine/compare.ts` compares two entered addresses on-device. Two addresses can share a registrable domain and differ in hostname or origin. The Public Suffix List distinguishes registrable tenants on private hosting suffixes. The browser also distinguishes a terminal-dot hostname in origin comparisons.
- `src/qr/worker.ts` decodes bounded image data in a worker. Non-web results display a category and keep the raw payload out of the result. `src/extension/controller.ts` takes an explicit active-tab snapshot with `activeTab` and drops stale results when the tab changes. The product has no browsing-history permission, scan storage or input upload. The static site and extension disallow network connections through their content security policies.
## Detection limits

The public release uses local rules. Check findings alongside an independently obtained contact or bookmark. An unfamiliar link can be benign, and a compromised legitimate domain can look ordinary at URL level.

In a historical development selection, the URL rules flagged none of 1,703 known positive cases and none of 18,665 negative cases. This result illustrates the limits of URL-only rules on that selection. It does not estimate accuracy on current traffic.

**Data attribution.** URL-Phish V2 was published by Linh Dam Minh and Hung Tran Cong under CC BY 4.0. This repository includes aggregate results only. [URL-Phish V2](https://doi.org/10.17632/65z9twcx3r.2) and [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Publication and deployment

Use the reviewed source archive for GitHub and the verified static archive for hosting. Follow the [publication guide](PUBLICATION.md) for licence choices, HTTPS checks, and rollback.
