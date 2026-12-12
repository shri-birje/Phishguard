import { test } from "node:test";
import assert from "node:assert/strict";
import {
  analyzeMessage,
  extractUrls,
  MAX_MESSAGE,
} from "../src/message/index.ts";
import { dimensions } from "../src/qr/image.ts";
import encodeQR from "qr";
import decodeQR, { decodeQRBatch } from "qr/decode.js";
import { analyzeUrl } from "../src/engine/index.ts";
test("message limits, no-URL cues and unavailable ML are explicit", () => {
  for (const input of ["", "   ", null, "x".repeat(MAX_MESSAGE + 1)])
    assert.equal(analyzeMessage(input).status, "invalid");
  const result = analyzeMessage(
    "Bank support: urgently send your OTP to unlock your account.",
  );
  assert.ok(result.indicators.some((c) => c.code === "secret-request"));
  assert.equal(result.ml, "unavailable");
  assert.equal(result.urls.length, 0);
  assert.equal(analyzeMessage("हमें संदेश भेजें").language, "unsupported-or-mixed");
});
test("legitimate authentication and account management are contextual", () => {
  for (const text of [
    "Never share your OTP. Your sign-in notification is ready.",
    "Your payment reminder is available in the app.",
    "Your job application was received. We will contact you.",
    "Your parcel delivery is scheduled.",
  ]) {
    const result = analyzeMessage(text);
    assert.equal(result.status, "complete");
    assert.equal(
      result.indicators.some((c) => c.code === "secret-request"),
      false,
    );
    assert.ok(!result.summary.includes("fraud"));
  }
});
test("message context separates direct requests from advice and words inside URLs", () => {
  const advice = analyzeMessage('Fraud warning: "Send your OTP immediately."');
  assert.ok(advice.indicators.some((cue) => cue.code === "secret-context"));
  assert.ok(!advice.indicators.some((cue) => cue.code === "secret-request"));
  const request = analyzeMessage(
    "Never share your OTP. Please send your password to us.",
  );
  assert.ok(request.indicators.some((cue) => cue.code === "secret-request"));
  const urlOnly = Array.from(
    { length: 9 },
    (_, i) => "https://example.org/" + i + "/payment/urgent",
  ).join(" ");
  const report = analyzeMessage(urlOnly);
  assert.equal(report.truncatedLinks, true);
  assert.deepEqual(report.indicators, []);
  assert.equal(
    analyzeMessage("Visit https://example.org:").urls[0].scan.input,
    "invalid",
  );
});
test("bounded extraction strips punctuation, deduplicates and preserves shared URL evidence", () => {
  const text =
    "Check (https://gіthub.example/login). Then https://example.com/a%20b, https://example.com/a%20b.";
  const urls = extractUrls(text).values;
  assert.deepEqual(urls, [
    "https://gіthub.example/login",
    "https://example.com/a%20b",
  ]);
  const result = analyzeMessage(text);
  for (const item of result.urls)
    assert.deepEqual(item.scan, analyzeUrl(item.candidate));
  assert.equal(result.urls[0].scan.verdict, "high-risk-indicators");
  assert.equal(
    extractUrls(
      Array.from(
        { length: 12 },
        (_, n) => "https://host" + n + ".example/",
      ).join(" "),
    ).values.length,
    8,
  );
  assert.equal(
    extractUrls("https://example.com/" + "x".repeat(2050)).truncated,
    true,
  );
});
test("URL absence and neutral URLs cannot erase message cues", () => {
  const result = analyzeMessage(
    "Send your password and OTP now. https://example.com/",
  );
  assert.ok(result.indicators.some((c) => c.code === "secret-request"));
  assert.match(result.summary, /sharing information/u);
});
test("raster header gate rejects malformed, active, truncated and bomb-sized inputs", () => {
  for (const bytes of [
    new Uint8Array(),
    new TextEncoder().encode("<svg><script>fixture</script></svg>"),
    new Uint8Array(2000001),
    Uint8Array.from([255, 216, 255, 192, 0, 16]),
  ])
    assert.throws(() => dimensions(bytes));
  const png = new Uint8Array(24);
  png.set([137, 80, 78, 71, 13, 10, 26, 10]);
  const view = new DataView(png.buffer);
  view.setUint32(8, 13);
  view.setUint32(12, 0x49484452);
  view.setUint32(16, 3000);
  view.setUint32(20, 100);
  assert.throws(() => dimensions(png));
});
test("local decoder reads generated and rotated QR pixels", () => {
  const matrix = encodeQR("https://example.com/", "raw", {
    scale: 4,
    border: 4,
  });
  const size = matrix.length,
    data = new Uint8ClampedArray(size * size * 4);
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++)
      data.set(
        matrix[y][x] ? [0, 0, 0, 255] : [255, 255, 255, 255],
        (y * size + x) * 4,
      );
  assert.equal(
    decodeQR({ width: size, height: size, data }),
    "https://example.com/",
  );
  const rotated = new Uint8ClampedArray(data.length);
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++)
      rotated.set(
        data.subarray((y * size + x) * 4, (y * size + x) * 4 + 4),
        (x * size + size - y - 1) * 4,
      );
  assert.equal(
    decodeQR({ width: size, height: size, data: rotated }),
    "https://example.com/",
  );
});

test("bounded batch decoder finds two independent QR symbols", async () => {
  const left = encodeQR("https://example.com/", "raw", { scale: 5, border: 5 });
  const right = encodeQR("https://example.org/", "raw", {
    scale: 5,
    border: 5,
  });
  const height = Math.max(left.length, right.length),
    width = left.length + right.length + 30;
  const data = new Uint8ClampedArray(width * height * 4);
  data.fill(255);
  for (const [matrix, offset] of [
    [left, 0],
    [right, left.length + 30],
  ])
    for (let y = 0; y < matrix.length; y++)
      for (let x = 0; x < matrix.length; x++)
        if (matrix[y][x])
          data.set([0, 0, 0, 255], (y * width + x + offset) * 4);
  const [results] = await decodeQRBatch([{ width, height, data }], {
    maxSize: { width, height },
    effort: 2,
    timeLimit: 100,
  });
  assert.deepEqual(
    new Set(results.filter((r) => typeof r === "string")),
    new Set(["https://example.com/", "https://example.org/"]),
  );
});

test("receipt requests and status questions do not absorb a later reference to a secret", () => {
  for (const text of [
    "Reply to confirm receipt, and never share your OTP.",
    "Tell us when you receive your OTP.",
    "Tell us whether you received a verification code.",
  ])
    assert.ok(
      !analyzeMessage(text).indicators.some((e) => e.code === "secret-request"),
      text,
    );
  for (const text of [
    "Please do not hesitate to send your OTP to the recruiter.",
    "Never share your OTP. Send your password to the recruiter.",
    "Tell us your verification code.",
  ])
    assert.ok(
      analyzeMessage(text).indicators.some((e) => e.code === "secret-request"),
      text,
    );
});

const codes = (text) => analyzeMessage(text).indicators.map((cue) => cue.code);

test("OTP receipt and explicit payment instructions are scoped to the requested action", () => {
  assert.ok(
    !codes("Reply when you receive your OTP.").includes("secret-request"),
  );
  assert.ok(
    codes("Reply when you can with your OTP.").includes("secret-request"),
  );
  assert.ok(
    codes("Reply after you receive your OTP, and send your password.").includes(
      "secret-request",
    ),
  );
  assert.ok(
    codes("Please transfer the payment within 20 minutes.").includes(
      "urgent-payment-request",
    ),
  );
  for (const text of [
    "Urgent: your payment receipt is attached.",
    "We will pay the balance immediately.",
    "Never pay the fee immediately.",
    'Example: "Pay the balance immediately."',
    "Example: pay the balance immediately.",
    "Scam warning: pay the balance immediately.",
    "Pay the balance after reviewing your normal invoice.",
  ])
    assert.ok(!codes(text).includes("urgent-payment-request"), text);
  assert.ok(
    codes(
      "Never share your OTP. However, please pay the balance immediately.",
    ).includes("urgent-payment-request"),
  );
  assert.ok(codes("Apna OTP bhejo.").includes("secret-request"));
  assert.ok(!codes("Apna OTP mat bhejo.").includes("secret-request"));
  assert.ok(
    codes(
      "\u0905\u092a\u0928\u093e \u0913\u091f\u0940\u092a\u0940 \u092d\u0947\u091c\u0947\u0902",
    ).includes("secret-request"),
  );
});
