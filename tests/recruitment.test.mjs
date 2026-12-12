import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeJob } from "../src/recruitment/index.ts";
import { identity } from "../src/recruitment/identity.ts";
import { segments } from "../src/context/clauses.ts";
import { analyzeUrl } from "../src/engine/index.ts";
import {
  contextualTitle,
  evidenceGroups,
} from "../src/evidence/presentation.ts";
const scan = (text) => analyzeJob({ text });
const warnings = (text) =>
  scan(text).findings.filter((f) => f.strength === "actionable");
test("applicant recruitment fees, deposits and designated equipment requests produce explainable evidence", () => {
  for (const text of [
    "Pay a registration fee to confirm your job offer.",
    "A refundable security deposit is mandatory before joining.",
    "Please pay the interview fee before we schedule your assessment.",
    "Transfer the mandatory training payment before starting.",
    "You must buy a laptop from our designated vendor before joining.",
    "Send the joining deposit to a personal account using UPI.",
  ])
    assert.ok(
      warnings(text).some((f) => f.code === "recruitment-payment"),
      text,
    );
});
test("credential requests are distinguished from OTP safety notices and employer promises", () => {
  assert.ok(
    warnings(
      "Share your OTP with the recruiter to confirm the interview.",
    ).some((f) => f.code === "credential-request"),
  );
  for (const text of [
    "Never share your OTP. We will never request your password.",
    "Do not send your password or PIN to anyone.",
    "Your OTP is for your own login. Do not share the code.",
    "We will pay approved travel expenses after your interview.",
  ])
    assert.equal(warnings(text).length, 0, text);
});
test("clause-local negation never clears a later real payment or secret request", () => {
  for (const text of [
    "No registration fee is required, but pay a security deposit before joining.",
    "Never share your password. Send your OTP to our agent.",
    "We never request your password, however transfer a joining fee now.",
    "No fee is needed and pay the joining deposit before starting.",
    "You must not only share your OTP but also pay the registration fee.",
  ])
    assert.ok(warnings(text).length > 0, text);
});
test("genuine interview, onboarding, agencies, official exam fees and reimbursement are contextual", () => {
  for (const text of [
    "You are invited to an interview tomorrow. Please confirm urgently.",
    "Provide your identity documents on the official secure onboarding portal after accepting the offer.",
    "Our staffing agency is recruiting for several employers. The position is remote.",
    "Pay the official government examination application fee through the official portal.",
    "The company will reimburse approved expenses after receipts are submitted.",
    "This work-from-home position involves remote interviews using WhatsApp.",
  ])
    assert.equal(warnings(text).length, 0, text);
});
test("warnings, reported scams and quoted examples do not become direct instructions", () => {
  for (const text of [
    "Scam warning: scammers ask you to pay a registration fee. Do not pay.",
    "Reported a scam: they asked me to share my OTP with the recruiter.",
    'Example request: "Pay a joining deposit before starting."',
    '"Send your password to the recruiter."',
    "If someone asks you to pay a registration fee, verify independently.",
  ])
    assert.equal(warnings(text).length, 0, text);
  assert.ok(
    warnings("If selected, you must pay the joining deposit before starting.")
      .length > 0,
  );
});
test("conditional demands, guarantees and early confidential documents remain bounded", () => {
  assert.ok(
    warnings("Your employment is guaranteed without an interview.").length > 0,
  );
  assert.ok(
    warnings(
      "Send your Aadhaar and bank details on WhatsApp before the interview.",
    ).some((f) => f.code === "identity-document-request"),
  );
  assert.equal(
    warnings(
      "The advertisement does not guarantee employment. An interview is required.",
    ).length,
    0,
  );
});
test("Hindi and Hinglish selected request forms preserve mixed reassurance evidence", () => {
  assert.ok(warnings("नौकरी की पुष्टि के लिए पंजीकरण शुल्क जमा करें।").length > 0);
  assert.ok(
    warnings("अपना ओटीपी भेजें।").some((f) => f.code === "credential-request"),
  );
  assert.equal(warnings("कभी अपना ओटीपी साझा न करें।").length, 0);
  assert.ok(
    warnings("Job confirm karne ke liye registration fee jama karo.").length >
      0,
  );
  assert.equal(
    warnings("Koi registration fee nahi dena. Interview kal hai.").length,
    0,
  );
  assert.ok(
    warnings("Password mat bhejo lekin registration fee jama karo.").length > 0,
  );
});
test("employer comparisons recognise exact official and scoped authorised domains without authenticating sender", () => {
  assert.equal(
    identity(
      "Infosys",
      "recruiter@infosys.com",
      "https://www.infosys.com/careers/",
    )[0].status,
    "verified-domain-relationship",
  );
  assert.equal(
    identity("TCS", "", "https://ibegin.tcsapps.com/")[1].status,
    "verified-domain-relationship",
  );
  assert.equal(
    identity("TCS", "name@ibegin.tcsapps.com", "")[0].status,
    "unverified-relationship",
  );
  assert.equal(
    identity(
      "Infosys",
      "name@agency.example",
      "https://www.linkedin.com/jobs/",
    )[1].status,
    "recognised-third-party-platform",
  );
  assert.equal(
    identity("Unknown Employer", "name@gmail.com", "")[0].status,
    "unverified-relationship",
  );
});
test("Unicode, ACE, fuzzy resemblance and malformed recruiter fields reuse the shared parser", () => {
  for (const url of [
    "https://infоsys.example/login",
    "https://" + new URL("https://inf\u043esys.example/").hostname + "/login",
    "https://infosys-careers.example/",
  ]) {
    const result = identity("Infosys", "", url)[1];
    assert.ok(
      ["potential-domain-impersonation", "invalid"].includes(result.status),
    );
  }
  assert.equal(
    identity("Infosys", "Recruiter <name@infosys.com>", "")[0].status,
    "invalid",
  );
  assert.equal(
    identity("Infosys", "name@infosys.com.evil.example", "")[0].status,
    "potential-domain-impersonation",
  );
  assert.equal(
    identity("Infosys", "name@infosys.com/?x=1", "")[0].status,
    "invalid",
  );
});
test("long descriptions check final requests, show limits, redact excerpt values and keep AI unavailable", () => {
  const value = scan(
    "Ordinary role description. ".repeat(700) +
      " Send your OTP to the recruiter before joining.",
  );
  assert.ok(
    value.findings.some(
      (f) => f.code === "credential-request" && f.strength === "actionable",
    ),
  );
  assert.equal(
    value.characters,
    (
      "Ordinary role description. ".repeat(700) +
      " Send your OTP to the recruiter before joining."
    ).length,
  );
  assert.equal(scan("a".repeat(24001)).status, "invalid");
  assert.equal(scan("中文招聘说明").coverage, "partial");
  assert.equal(value.ai, "unavailable");
  const secret = scan(
    "Send password is EXAMPLE_SECRET_VALUE to recruiter at user@example.com and pay registration fee 123456.",
  );
  assert.ok(!JSON.stringify(secret.findings).includes("EXAMPLE_SECRET_VALUE"));
  assert.ok(!JSON.stringify(secret.findings).includes("user@example.com"));
  assert.ok(segments("x".repeat(2000)).every((s) => s.text.length <= 800));
});
test("presentation separates informational resemblance without changing M11 verdicts or strong findings", () => {
  const r = analyzeUrl("https://payapl.example/");
  assert.equal(r.verdict, "no-indicators");
  assert.ok(
    evidenceGroups(r).informational.some((e) => e.code === "brand-typo"),
  );
  assert.equal(evidenceGroups(r).actionable.length, 0);
  assert.equal(
    contextualTitle(r, "fallback"),
    "No actionable URL indicators detected",
  );
  const strong = analyzeUrl("https://lіnkedin.example/login");
  assert.equal(strong.verdict, "high-risk-indicators");
  assert.ok(evidenceGroups(strong).actionable.length);
  assert.equal(
    contextualTitle(strong, "High-risk indicators"),
    "High-risk indicators",
  );
});

test("display limits cannot suppress a stronger request near the end of a description", () => {
  const text =
    Array.from(
      { length: 60 },
      (_, i) =>
        "Urgent interview scheduling for team " +
        String.fromCharCode(65 + Math.floor(i / 26)) +
        String.fromCharCode(65 + (i % 26)) +
        ".",
    ).join(" ") + " Share your OTP with our recruiter.";
  const result = analyzeJob({ text });
  assert.equal(result.assessment, "High-risk indicators detected");
  assert.ok(
    result.findings.some(
      (f) => f.code === "credential-request" && f.strength === "actionable",
    ),
  );
});

test("recruitment instructions preserve an independent request and contextualize receipt confirmations", () => {
  const notice = analyzeJob({
    text: "Reply to confirm receipt, and never share your OTP.",
  });
  assert.ok(
    !notice.findings.some(
      (f) => f.code === "credential-request" && f.strength === "actionable",
    ),
  );
  const request = analyzeJob({
    text: "Please do not hesitate to send your OTP to the recruiter.",
  });
  assert.ok(
    request.findings.some(
      (f) => f.code === "credential-request" && f.strength === "actionable",
    ),
  );
  const offHost = analyzeJob({
    text: "We would like to arrange your interview.",
    employer: "Microsoft",
    application: "https://example.org/microsoft.com/",
  });
  assert.equal(
    offHost.relationships.find((r) => r.field === "application").status,
    "unverified-relationship",
  );
});

test("recruitment analysis keeps link evidence separate from instructions in prose", () => {
  const link = "https://example.org/send-your-otp";
  const benign = analyzeJob({
    text: "Interview details are available at " + link,
  });
  assert.equal(benign.links.length, 1);
  assert.ok(
    !benign.findings.some((finding) => finding.code === "credential-request"),
  );
  const real = analyzeJob({
    text:
      "Read the invitation at " + link + ". Send your OTP to secure your job.",
  });
  assert.ok(
    real.findings.some(
      (finding) =>
        finding.code === "credential-request" &&
        finding.strength === "actionable",
    ),
  );
  const report = analyzeJob({
    text: 'Recruitment scam warning: "pay the training fee." Your interview is at 10.',
  });
  assert.ok(
    !report.findings.some((finding) => finding.strength === "actionable"),
  );
});
