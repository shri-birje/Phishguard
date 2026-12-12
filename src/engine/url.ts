import { parse as parseSuffix } from "tldts";
import punycode from "punycode/punycode.js";
import type { AddressScope, AddressType, ParseResult } from "./types.ts";

export const MAX_URL_LENGTH = 2048;
const forbidden =
  /[\p{Cc}\p{White_Space}\p{Surrogate}\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069<>"\\]/u;
const hostSeparators = /[%\u3002\uFF0E\uFF61]/u;
const schemePattern = /^([a-z][a-z\d+.-]*):/i;
const authorityPattern = /^(\[[^\]]+\]|[^:[\]]+)(?::([0-9]+))?$/;
const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const dottedIp = /^(?:[0-9]+\.){3}[0-9]+$/;

function ipv4Scope(host: string): AddressScope {
  const [a = 0, b = 0, c = 0] = host.split(".").map(Number);
  if (a === 127) return "loopback";
  if (a === 169 && b === 254) return "link-local";
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168))
    return "private";
  if (
    a === 0 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113)
  )
    return "special";
  return "public";
}

function ipv6Scope(host: string): AddressScope {
  if (host === "[::1]") return "loopback";
  if (/^\[f[cd]/.test(host)) return "private";
  if (/^\[fe[89ab]/.test(host)) return "link-local";
  const mapped = /^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/.exec(host);
  if (mapped?.[1] && mapped[2]) {
    const a = Number.parseInt(mapped[1], 16);
    const b = Number.parseInt(mapped[2], 16);
    return ipv4Scope([a >> 8, a & 255, b >> 8, b & 255].join("."));
  }
  return /^\[[23]/.test(host) && !/^\[2001:db8(?::|\])/.test(host)
    ? "public"
    : "special";
}

export function parseUrl(input: unknown): ParseResult {
  if (typeof input !== "string")
    return { status: "invalid", issue: "malformed" };
  if (input.length > MAX_URL_LENGTH)
    return { status: "invalid", issue: "too-long" };
  const source = input.replace(/^ +| +$/g, "");
  if (!source) return { status: "invalid", issue: "empty" };
  if (forbidden.test(source))
    return { status: "invalid", issue: "unsafe-character" };

  const protocol = schemePattern.exec(source)?.[1]?.toLowerCase();
  if (
    !protocol ||
    /^(?:localhost|[^:/?#]+\.[^:/?#]+):\d+(?:[/?#]|$)/iu.test(source)
  ) {
    return { status: "unsupported", issue: "scheme-required" };
  }
  if (protocol !== "http" && protocol !== "https") {
    return { status: "unsupported", issue: "unsupported-scheme" };
  }

  const parts = /^https?:\/\/([^/?#]+)([^?#]*)(\?[^#]*)?(#.*)?$/iu.exec(source);
  if (!parts?.[1]) return { status: "invalid", issue: "malformed" };
  const authority = parts[1];
  if (authority.includes("@"))
    return { status: "invalid", issue: "credentials" };
  if (hostSeparators.test(authority))
    return { status: "invalid", issue: "unsafe-host" };
  const hostPort = authorityPattern.exec(authority);
  if (!hostPort?.[1]) return { status: "invalid", issue: "unsafe-host" };
  const rawHost = hostPort[1];
  const explicitPort = hostPort[2] === undefined ? null : Number(hostPort[2]);
  if (explicitPort !== null && (explicitPort < 1 || explicitPort > 65535)) {
    return { status: "invalid", issue: "unsafe-host" };
  }
  const path = parts[2] || "/";
  const query = parts[3] || "";
  const fragment = parts[4] || "";
  if (/%(?![0-9a-f]{2})/i.test(path + query + fragment)) {
    return { status: "invalid", issue: "ambiguous-path" };
  }

  try {
    const browserUrl = new URL(source);
    const hasQuery = browserUrl.href.split("#", 1)[0]?.includes("?") ?? false;
    const serializedQuery = hasQuery ? browserUrl.search || "?" : "";
    const serializedFragment = browserUrl.href.includes("#")
      ? browserUrl.hash || "#"
      : "";
    if (
      browserUrl.pathname !== path ||
      serializedQuery !== query ||
      serializedFragment !== fragment
    ) {
      return { status: "unsupported", issue: "ambiguous-path" };
    }
    const asciiHost = browserUrl.hostname.replace(/\.$/u, "").toLowerCase();
    const trailingDot = browserUrl.hostname.endsWith(".");
    const addressType: AddressType = asciiHost.startsWith("[")
      ? "ipv6"
      : dottedIp.test(asciiHost)
        ? "ipv4"
        : "domain";
    if (addressType === "ipv4" && asciiHost !== rawHost) {
      return { status: "invalid", issue: "unsafe-host" };
    }
    const addressScope =
      addressType === "ipv4"
        ? ipv4Scope(asciiHost)
        : addressType === "ipv6"
          ? ipv6Scope(asciiHost)
          : "public";

    let unicodeHost = asciiHost;
    let privateSuffix = false;
    let registrableDomain: string | null = null;
    let publicSuffix: string | null = null;
    let registrableLabel: string | null = null;
    let unicodeLabels: string[] = [];
    let subdomainLabels: string[] = [];
    if (addressType === "domain") {
      const labels = asciiHost.split(".");
      if (
        asciiHost.length > 253 ||
        labels.some((label) => !labelPattern.test(label))
      ) {
        return { status: "invalid", issue: "unsafe-host" };
      }
      if (
        labels.length < 2 ||
        asciiHost.endsWith(".localhost") ||
        asciiHost.endsWith(".local")
      ) {
        return { status: "unsupported", issue: "local-name" };
      }
      unicodeLabels = labels.map((label) => punycode.toUnicode(label));
      unicodeHost = unicodeLabels.join(".");
      if (new URL("https://" + unicodeHost).hostname !== asciiHost) {
        return { status: "invalid", issue: "unsafe-host" };
      }
      const suffix = parseSuffix(asciiHost, {
        allowPrivateDomains: true,
        extractHostname: false,
      });
      registrableDomain = suffix.domain;
      publicSuffix = suffix.publicSuffix;
      privateSuffix = suffix.isPrivate === true;
      if (registrableDomain && publicSuffix) {
        const registrationIndex =
          labels.length - publicSuffix.split(".").length - 1;
        registrableLabel = unicodeLabels[registrationIndex] ?? null;
        subdomainLabels = unicodeLabels.slice(0, registrationIndex);
      }
    }

    return {
      status: "valid",
      url: {
        input: source,
        canonical:
          protocol +
          "://" +
          browserUrl.hostname +
          (explicitPort === null ? "" : ":" + explicitPort) +
          path +
          query +
          fragment,
        scheme: protocol,
        rawHost,
        asciiHost,
        unicodeHost,
        explicitPort,
        trailingDot,
        addressType,
        addressScope,
        registrableDomain,
        publicSuffix,
        privateSuffix,
        registrableLabel,
        unicodeLabels,
        subdomainLabels,
        path,
        query,
        fragment,
      },
    };
  } catch {
    return { status: "invalid", issue: "unsafe-host" };
  }
}
