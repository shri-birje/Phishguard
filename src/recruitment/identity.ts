import { analyzeUrl } from "../engine/index.ts";
import { brandRegistry } from "../engine/brand.ts";
import type { ScanResult } from "../engine/index.ts";
import { guidance } from "./guidance.ts";
export type Relationship =
  | "verified-domain-relationship"
  | "unverified-relationship"
  | "potential-domain-impersonation"
  | "recognised-third-party-platform"
  | "insufficient-information"
  | "invalid";
export interface IdentityFinding {
  field: "email" | "application";
  status: Relationship;
  domain?: string;
  detail: string;
  scan?: ScanResult;
}
const platforms = new Set(["LinkedIn", "Naukri", "Indeed", "Internshala"]);
export function claimedBrand(value: string) {
  const normalized = value.trim().toLowerCase().replace(/\s+/gu, " ");
  const named = guidance.find((g) =>
    g.aliases.some((alias) => alias === normalized),
  )?.brand;
  return brandRegistry.find(
    (entry) =>
      entry.brand === named ||
      entry.brand.toLowerCase() === normalized ||
      entry.tokens.includes(normalized),
  );
}
export function identity(
  employer: string,
  email: string,
  application: string,
): IdentityFinding[] {
  const brand = claimedBrand(employer);
  const result: IdentityFinding[] = [];
  function compare(field: IdentityFinding["field"], scan: ScanResult) {
    if (scan.input !== "valid" || !scan.host?.registrableDomain) {
      result.push({
        field,
        status: "invalid",
        detail:
          "Enter a supported public-domain address. No mailbox or destination was contacted.",
      });
      return;
    }
    const domain = scan.host.ascii,
      relation = scan.brands.find((b) => b.brand === brand?.brand);
    let status: Relationship = "unverified-relationship";
    let detail =
      "No documented employer relationship is established. A mismatch alone does not establish fraud; staffing agencies and unlisted partners may be legitimate.";
    if (brand && relation?.relationship === "official") {
      status = "verified-domain-relationship";
      detail =
        "The domain matches the registry's official employer relationship. This does not authenticate the sender, job or mailbox.";
    } else if (
      field === "application" &&
      brand &&
      relation?.relationship === "authorized"
    ) {
      status = "verified-domain-relationship";
      detail =
        "This exact application hostname has a documented service relationship. It does not verify this advertisement.";
    } else if (
      field === "application" &&
      scan.brands.some(
        (b) => platforms.has(b.brand) && b.relationship === "official",
      )
    ) {
      status = "recognised-third-party-platform";
      detail =
        "A recognised job platform domain is present. Individual listings and employer authorisation are unverified.";
    } else if (brand && relation?.relationship === "similarity") {
      status = "potential-domain-impersonation";
      detail =
        "The domain resembles the claimed employer under the shared Unicode/token/fuzzy checks, without a verified relationship. Inspect the domain and verify through an official channel.";
    } else if (!employer.trim()) {
      status = "insufficient-information";
      detail =
        "No claimed employer was supplied for comparison. Domain spelling alone does not establish who sent this.";
    } else if (!brand) {
      status = "unverified-relationship";
      detail =
        "This employer is outside the verified registry. No ownership, partner or sender claim can be established.";
    }
    result.push({ field, status, domain, detail, scan });
  }
  if (email.trim()) {
    const parts = email.trim().split("@");
    if (
      parts.length !== 2 ||
      !/^[a-z0-9.!#$%&'*+/=?^_{}|~-]{1,64}$/iu.test(parts[0] ?? "") ||
      !/^[^\s@/?#:[\]<>"\\]+$/u.test(parts[1] ?? "")
    )
      result.push({
        field: "email",
        status: "invalid",
        detail:
          "Use a single recruiter email address with a supported local part and domain. Display names and mailbox verification are unsupported.",
      });
    else compare("email", analyzeUrl("https://" + parts[1] + "/"));
  } else
    result.push({
      field: "email",
      status: "insufficient-information",
      detail: "Recruiter email not supplied.",
    });
  if (application.trim())
    compare("application", analyzeUrl(application.trim()));
  else
    result.push({
      field: "application",
      status: "insufficient-information",
      detail: "Application URL not supplied.",
    });
  return result;
}
