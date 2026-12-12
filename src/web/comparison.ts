import { compareAddresses } from "../engine/compare.ts";
import { inputMessages } from "../engine/index.ts";

const form = document.querySelector<HTMLFormElement>("#compare-form")!;
const reference = document.querySelector<HTMLInputElement>("#reference-url")!;
const output = document.querySelector<HTMLElement>("#compare-result")!;
const status = document.querySelector<HTMLElement>("#compare-status")!;

function element(tag: string, text: string) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

export function connectComparison(address: HTMLInputElement) {
  const clear = () => {
    output.hidden = true;
    output.replaceChildren();
    status.textContent = "";
    reference.removeAttribute("aria-invalid");
  };
  reference.addEventListener("input", clear);
  address.addEventListener("input", clear);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    clear();
    const result = compareAddresses(address.value, reference.value);
    if (result.status === "invalid") {
      if (result.addressIssue)
        output.append(
          element("p", "Web address. " + inputMessages[result.addressIssue]),
        );
      if (result.referenceIssue) {
        output.append(
          element(
            "p",
            "Expected address. " + inputMessages[result.referenceIssue],
          ),
        );
        reference.setAttribute("aria-invalid", "true");
      }
      output.hidden = false;
      status.textContent = "Check the addresses above.";
      (result.addressIssue ? address : reference).focus();
      return;
    }
    const { observed, expected } = result;
    const rows = [
      [
        "Registrable domain",
        observed.domain,
        expected.domain,
        result.sameDomain,
      ],
      [
        "ASCII hostname",
        observed.hostname,
        expected.hostname,
        result.sameHostname,
      ],
      [
        "Unicode hostname",
        observed.unicode,
        expected.unicode,
        result.sameHostname,
      ],
      [
        "Subdomain",
        observed.subdomain || "None",
        expected.subdomain || "None",
        observed.subdomain === expected.subdomain,
      ],
      [
        "Scheme",
        observed.scheme,
        expected.scheme,
        observed.scheme === expected.scheme,
      ],
      [
        "Effective port",
        observed.port,
        expected.port,
        observed.port === expected.port,
      ],
      ["Origin", observed.origin, expected.origin, result.sameOrigin],
    ] as const;
    const list = document.createElement("dl");
    list.className = "address-differences";
    for (const [name, left, right, match] of rows) {
      const heading = element("dt", name);
      const state = element(
        "span",
        match === null ? "Unavailable" : match ? "Same" : "Different",
      );
      state.className = "comparison-state";
      state.dataset.match = String(match);
      heading.append(" ", state);
      const values = document.createElement("dd");
      values.append(
        "Web address ",
        element("bdi", left ?? "Unavailable"),
        element("br", ""),
        "Expected address ",
        element("bdi", right ?? "Unavailable"),
      );
      list.append(heading, values);
    }
    output.append(list);
    if (result.domainResemblance || result.hostResemblance) {
      output.append(
        element(
          "p",
          result.hostResemblance
            ? "The hostnames contain different characters with similar shapes."
            : "The registrable domain labels contain different characters with similar shapes.",
        ),
      );
      if (result.confusables.length) {
        const pairs = document.createElement("ul");
        for (const pair of result.confusables) {
          const item = document.createElement("li");
          item.append(
            element("bdi", pair.observed),
            " (" + pair.codePoint + ") resembles ",
            element("bdi", pair.resembles),
          );
          pairs.append(item);
        }
        output.append(pairs);
      }
    }
    for (const [label, inspection] of [
      ["Web address", observed],
      ["Expected address", expected],
    ] as const) {
      if (!inspection.brands.length && !inspection.brandFindings.length)
        continue;
      output.append(element("h3", label + " brand findings"));
      const findings = document.createElement("ul");
      for (const { brand, relationship } of inspection.brands) {
        if (relationship === "official" || relationship === "authorized")
          findings.append(
            element(
              "li",
              brand +
                " has a documented registry relationship with this address.",
            ),
          );
      }
      for (const finding of inspection.brandFindings)
        findings.append(element("li", finding.explanation));
      output.append(findings);
    }
    output.hidden = false;
    status.textContent = result.sameOrigin
      ? "Same origin. A match cannot establish legitimacy."
      : "Different origins. Compare the hostname, scheme and port below.";
  });
  return () => {
    reference.value = "";
    clear();
  };
}
