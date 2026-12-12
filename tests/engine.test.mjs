import { compareAddresses } from "../src/engine/compare.ts";
import { qrPayloadKind } from "../src/qr/payload.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  analyzeUrl,
  DETECTION_VERSION,
  MAX_URL_LENGTH,
} from "../src/engine/index.ts";
import { FEATURE_IDS, lexicalFeatures } from "../src/engine/lexical.ts";
import { decide, uniqueEvidence } from "../src/engine/policy.ts";
import { analyzeScripts, confusableSkeleton } from "../src/engine/unicode.ts";
import { parseUrl } from "../src/engine/url.ts";
import { canary, fixtures } from "./fixtures/urls.mjs";

const complete = ["url", "lexical", "unicode", "brand"].map((id) => ({
  id,
  status: "complete",
}));
const codes = (result) => result.evidence.map((entry) => entry.code);
function parsed(value) {
  const result = parseUrl(value);
  assert.equal(result.status, "valid");
  return result.url;
}

test("normalizes HTTP(S) scheme and host while preserving explicit origin and suffix components", () => {
  const value = parsed(
    "  HTTPS://EXAMPLE.COM.:443/a%2fb?a=x%252F&b=two+parts#part  ",
  );
  assert.equal(value.asciiHost, "example.com");
  assert.equal(
    value.canonical,
    "https://example.com.:443/a%2fb?a=x%252F&b=two+parts#part",
  );
  assert.equal(value.explicitPort, 443);
  assert.equal(value.trailingDot, true);
  assert.equal(
    parsed("http://example.org?#").canonical,
    "http://example.org/?#",
  );
});
test("reports missing scheme and unsupported protocols", () => {
  for (const value of [
    "example.com",
    "//example.com",
    "example.com:443/path",
    "localhost:8080",
  ]) {
    assert.deepEqual(parseUrl(value), {
      status: "unsupported",
      issue: "scheme-required",
    });
  }
  for (const value of [
    "file:///example",
    "data:text/plain,test",
    "javascript:void(0)",
    "ftp://example.org",
  ]) {
    assert.deepEqual(parseUrl(value), {
      status: "unsupported",
      issue: "unsupported-scheme",
    });
  }
  assert.deepEqual(parseUrl("http:/example.org"), {
    status: "invalid",
    issue: "malformed",
  });
});
test("bounds input and rejects whitespace, controls, malformed hosts and credentials", () => {
  assert.equal(parseUrl("").issue, "empty");
  assert.equal(parseUrl(" ".repeat(MAX_URL_LENGTH + 1)).issue, "too-long");
  assert.equal(parseUrl({}).issue, "malformed");
  for (const value of [
    "https://ex ample.org",
    "\nhttps://example.org",
    fixtures.html,
    "https://example.org\\@test.example",
  ]) {
    assert.equal(parseUrl(value).issue, "unsafe-character");
  }
  for (const value of [
    "https://example.org:65536",
    "https://example..org",
    "https://-example.org",
    "https://_test.example",
    "https://%65xample.org",
    "https://example\u3002org",
  ]) {
    assert.equal(parseUrl(value).issue, "unsafe-host");
  }
  assert.equal(parseUrl(fixtures.withCredentials).issue, "credentials");
});
test("preserves encoded delimiters and rejects repairs or invalid percent escapes", () => {
  assert.equal(parsed("https://example.org/a%2fb?q=%252f").path, "/a%2fb");
  for (const value of [
    "https://example.org/a/../b",
    "https://example.org/%2e/a",
    "https://example.org/?literal='",
    "https://example.org/%xx",
  ]) {
    assert.equal(parseUrl(value).issue, "ambiguous-path");
  }
});
test("classifies numeric hosts and rejects alternate IPv4 spellings", () => {
  assert.equal(parsed("https://192.0.2.1").addressScope, "special");
  assert.equal(parsed("https://10.0.0.2").addressScope, "private");
  assert.equal(parsed("http://127.0.0.1").addressScope, "loopback");
  assert.equal(parsed("https://[2001:db8::1]/").addressScope, "special");
  assert.equal(parsed("https://[::ffff:192.168.0.1]/").addressScope, "private");
  assert.equal(parsed("https://[fe80::1]/").addressScope, "link-local");
  assert.equal(parsed("https://[::1]/").addressType, "ipv6");
  for (const value of [
    "https://127.1",
    "https://0x7f000001",
    "https://0177.0.0.1",
    "https://127.0.0.1.",
  ]) {
    assert.equal(parseUrl(value).issue, "unsafe-host");
  }
  assert.equal(parseUrl("https://localhost").issue, "local-name");
});
test("uses PSL wildcard, exception, multi-label and private suffix rules", () => {
  assert.equal(
    parsed("https://part.example.co.uk").registrableDomain,
    "example.co.uk",
  );
  assert.equal(
    parsed("https://a.name.github.io").registrableDomain,
    "name.github.io",
  );
  assert.equal(parsed("https://a.b.ck").publicSuffix, "b.ck");
  assert.equal(parsed("https://www.ck").publicSuffix, "ck");
  assert.equal(parsed("https://co.uk").registrableDomain, null);
});
test("Unicode and Punycode identify the same hostname and verdict", () => {
  const unicode = analyzeUrl(fixtures.idn);
  const ascii = analyzeUrl(fixtures.ace);
  assert.deepEqual(unicode.host, ascii.host);
  assert.equal(unicode.host.unicode, "bücher.example");
  assert.equal(ascii.verdict, "no-indicators");
  assert.deepEqual(unicode.evidence, ascii.evidence);
  assert.equal(parseUrl("https://xn--.example").status, "invalid");
});
test("uses deterministic skeletons and recognizes an IDN brand lookalike", () => {
  assert.equal(confusableSkeleton("аpple"), confusableSkeleton("apple"));
  assert.equal(analyzeScripts("аpple").mixed, true);
  const result = analyzeUrl(fixtures.homograph);
  assert.equal(result.verdict, "suspicious-indicators");
  assert.deepEqual(
    result.evidence.find((entry) => entry.code === "brand-homograph")
      .comparison[0],
    {
      observed: "а",
      codePoint: "U+0430",
      name: "CYRILLIC SMALL LETTER A",
      resembles: "a",
    },
  );
});
test("single-script confusable labels produce whole-script brand evidence", () => {
  const host = parsed(fixtures.wholeScript);
  assert.equal(analyzeScripts(host.registrableLabel).single, "Cyrl");
  assert.ok(
    codes(analyzeUrl(fixtures.wholeScript)).includes("whole-script-brand"),
  );
});
test("invisible hostname characters survive analysis of the original representation", () => {
  const result = analyzeUrl("https://ex\u200bample.org/");
  assert.equal(result.host.ascii, "example.org");
  assert.ok(codes(result).includes("invisible-unicode"));
});
test("legitimate scripts and multilingual labels do not trigger a suspicious verdict by themselves", () => {
  for (const url of fixtures.legitimateScripts) {
    assert.equal(analyzeUrl(url).verdict, "no-indicators", url);
  }
  assert.equal(analyzeScripts("漢字かな").mixed, false);
  assert.equal(analyzeScripts("한국漢字").mixed, false);
});
test("detects brand typos, unrelated domain tokens, deceptive subdomains and user-hosted claims", () => {
  assert.ok(codes(analyzeUrl(fixtures.typo)).includes("brand-typo"));
  assert.ok(
    codes(analyzeUrl(fixtures.brandDomain)).includes("brand-domain-token"),
  );
  assert.ok(
    codes(analyzeUrl(fixtures.deceptiveSubdomain)).includes(
      "brand-in-subdomain",
    ),
  );
  const hosting = analyzeUrl(fixtures.brandedHosting);
  assert.ok(codes(hosting).includes("related-user-hosting"));
  assert.ok(codes(hosting).includes("brand-domain-token"));
  assert.deepEqual(analyzeUrl("https://docs.github.com/").brands, [
    { brand: "GitHub", relationship: "official" },
  ]);
  assert.deepEqual(analyzeUrl("https://gh-user.github.io/").brands, [
    { brand: "GitHub", relationship: "related" },
  ]);
});
test("lexical features use fixed field order and numeric values only", () => {
  const fields = lexicalFeatures(
    parsed("https://one.two.example.org/a/b?verify=true&x=%25%25#text"),
  );
  assert.deepEqual(Object.keys(fields), FEATURE_IDS);
  assert.equal(fields.subdomainDepth, 2);
  assert.equal(fields.pathSegments, 2);
  assert.equal(fields.queryParameters, 2);
  assert.equal(fields.signInContext, 1);
  assert.equal(fields.encodedPercentCount, 2);
  assert.ok(Object.values(fields).every(Number.isFinite));
});
test("one corroborated homograph yields high-risk and an HTTPS-only address stays neutral", () => {
  assert.equal(analyzeUrl(fixtures.high).verdict, "high-risk-indicators");
  assert.equal(analyzeUrl(fixtures.neutral).verdict, "no-indicators");
  assert.equal(
    analyzeUrl("https://paypal.example/signin").verdict,
    "suspicious-indicators",
  );
});
test("deduplication keeps the stronger record and missing checks never discard evidence", () => {
  const found = analyzeUrl(fixtures.high);
  const strong = found.evidence.find((entry) => entry.strength === "strong");
  assert.ok(strong);
  const weak = { ...strong, severity: "info", strength: "context" };
  assert.deepEqual(uniqueEvidence([weak, strong, weak]), [strong]);
  const degraded = complete.filter(({ id }) => id !== "unicode");
  const retained = decide("valid", [...found.evidence, weak], degraded);
  assert.equal(retained.verdict, "high-risk-indicators");
  assert.equal(retained.coverage, "partial");
  assert.deepEqual(retained.evidence, found.evidence);
});
test("distinguishes partial analysis, unavailable checks, invalid input and a neutral local verdict", () => {
  assert.equal(decide("valid", [], []).verdict, "unavailable");
  assert.equal(decide("valid", [], complete.slice(0, 2)).verdict, "incomplete");
  assert.equal(decide("valid", [], complete).verdict, "no-indicators");
  assert.equal(analyzeUrl("https://192.0.2.1").verdict, "incomplete");
  assert.equal(analyzeUrl(fixtures.withCredentials).verdict, "invalid-input");
  assert.equal(analyzeUrl("example.org").verdict, "unsupported-input");
});
test("scanner results preserve only allowed host data and deterministically omit sensitive components", () => {
  const result = analyzeUrl(fixtures.withPrivateParts);
  assert.equal(result.version, DETECTION_VERSION);
  assert.equal(result.model, null);
  assert.deepEqual(result, analyzeUrl(fixtures.withPrivateParts));
  assert.ok(!JSON.stringify(result).includes(canary));
  assert.ok(
    !JSON.stringify(analyzeUrl(fixtures.withCredentials)).includes(canary),
  );
  assert.equal(
    result.checks.find(({ id }) => id === "reputation").status,
    "unavailable",
  );
});
test("analysis does not invoke fetch", () => {
  const previous = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = () => {
    calls++;
    throw new Error("Unexpected fetch");
  };
  try {
    assert.equal(analyzeUrl(fixtures.high).verdict, "high-risk-indicators");
    assert.equal(calls, 0);
  } finally {
    globalThis.fetch = previous;
  }
});

test("domain placement distinguishes complete host labels, paths and query values", () => {
  const twoDomains = analyzeUrl(
    "https://support.paypal.com.microsoft.com.accounts.example.org/",
  );
  assert.equal(twoDomains.verdict, "no-indicators");
  assert.equal(twoDomains.host.registrableDomain, "example.org");
  const embeds = twoDomains.evidence.filter(
    (e) => e.code === "brand-embedded-domain",
  );
  assert.deepEqual(
    new Set(embeds.map((e) => e.brand)),
    new Set(["PayPal", "Microsoft"]),
  );
  assert.ok(
    embeds.every(
      (e) =>
        e.strength === "context" && /inside the subdomain/u.test(e.explanation),
    ),
  );
  const otherComponents = analyzeUrl(
    "https://example.org/paypal.com/?next=https%3A%2F%2Fmicrosoft.com%2Flogin%3Ftoken%3Dfixture-canary",
  );
  assert.equal(otherComponents.verdict, "no-indicators");
  assert.deepEqual(
    new Set(
      otherComponents.evidence
        .filter((e) => e.code === "brand-reference-components")
        .map((e) => e.brand),
    ),
    new Set(["PayPal", "Microsoft"]),
  );
  assert.ok(!otherComponents.brands.length);
  assert.ok(!JSON.stringify(otherComponents).includes("fixture-canary"));
  for (const url of [
    "https://support.notpaypal.com.example.org/",
    "https://example.org/notpaypal.com/?domain=paypal.com.example.org",
    "https://paypal.com/",
  ]) {
    assert.ok(
      !analyzeUrl(url).evidence.some((e) =>
        ["brand-reference-components", "brand-embedded-domain"].includes(
          e.code,
        ),
      ),
    );
  }
  assert.equal(
    analyzeUrl("https://support.paypal.com.accounts.example.org/", {
      embeddedDomainWarning: true,
    }).verdict,
    "no-indicators",
  );
});

test("address comparison distinguishes origin, exact host, registration and confusable labels", () => {
  const expected = "https://example.org/";
  const subdomain = compareAddresses(
    "https://login.example.org:443/",
    expected,
  );
  assert.deepEqual(
    [subdomain.sameOrigin, subdomain.sameHostname, subdomain.sameDomain],
    [false, false, true],
  );
  const remotePort = compareAddresses("https://example.org:444/", expected);
  assert.deepEqual(
    [remotePort.sameOrigin, remotePort.sameHostname, remotePort.sameDomain],
    [false, true, true],
  );
  assert.equal(
    compareAddresses("https://example.org:443/", expected).sameOrigin,
    true,
  );
  assert.equal(
    compareAddresses("http://example.org/", expected).sameOrigin,
    false,
  );
  assert.equal(
    compareAddresses("https://example.org./", expected).sameHostname,
    false,
  );
  assert.equal(
    compareAddresses("https://a.github.io/", "https://b.github.io/").sameDomain,
    false,
  );
  assert.equal(
    compareAddresses("http://127.0.0.1/", "http://127.0.0.1/").sameDomain,
    null,
  );
  const lookalike = compareAddresses(
    "https://p\u0430ypal.example.org/private?token=fixture-secret",
    "https://paypal.example.org/",
  );
  assert.equal(lookalike.hostResemblance, true);
  assert.ok(lookalike.confusables.some((pair) => pair.codePoint === "U+0430"));
  const encoded = compareAddresses(
    "https://" + lookalike.observed.hostname,
    "https://p\u0430ypal.example.org/",
  );
  assert.equal(encoded.sameOrigin, true);
  assert.doesNotMatch(JSON.stringify(lookalike), /fixture-secret|\/private/);
  const brand = compareAddresses(
    "https://paypal.com.accounts.example.org/",
    "https://www.paypal.com/",
  );
  assert.ok(
    brand.observed.brandFindings.some(
      (finding) => finding.code === "brand-embedded-domain",
    ),
  );
  assert.ok(
    brand.expected.brands.some((match) => match.relationship === "official"),
  );
  assert.equal(
    compareAddresses("https://user:pass@example.org", expected).addressIssue,
    "credentials",
  );
});

test("URL dot and hosting facts stay informational and keep independent warnings", () => {
  for (const [address, code] of [
    ["https://example.org./", "trailing-dot"],
    ["https://tenant.github.io/", "private-hosting-boundary"],
  ]) {
    const scan = analyzeUrl(address);
    assert.equal(scan.verdict, "no-indicators");
    assert.ok(
      scan.evidence.some(
        (finding) => finding.code === code && finding.strength === "context",
      ),
    );
  }
  assert.ok(
    !analyzeUrl("https://example.org/").evidence.some((finding) =>
      ["trailing-dot", "private-hosting-boundary"].includes(finding.code),
    ),
  );
  assert.ok(
    !analyzeUrl("https://github.io/").evidence.some(
      (finding) => finding.code === "private-hosting-boundary",
    ),
  );
  const warning = analyzeUrl("https://\u0430pple.example/signin");
  assert.equal(warning.verdict, "high-risk-indicators");
  assert.equal(
    analyzeUrl("https://\u0430pple.example./signin").verdict,
    warning.verdict,
  );
});

test("QR categories return fixed labels with no payload contents", () => {
  for (const [payload, label] of [
    ["upi://pay?pa=fixture-secret", "Payment instructions"],
    ["BEGIN:VCARD\nFN:fixture-secret", "Contact details"],
    ["WIFI:T:WPA;S:fixture-secret;P:secret;;", "Wi-Fi configuration"],
    ["otpauth://totp/example?secret=fixture-secret", "Authentication setup"],
    ["sms:fixture-secret", "Communication action"],
    ["javascript:fixture-secret", "Unsupported action"],
    ["An ordinary note with fixture-secret", "Text payload"],
  ])
    assert.deepEqual(qrPayloadKind(payload), { web: false, label });
  assert.deepEqual(qrPayloadKind("https://example.org/private"), {
    web: true,
    label: "Decoded web address",
  });
});
