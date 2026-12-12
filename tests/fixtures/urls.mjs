export const canary = "synthetic-private-m1-canary";
export const fixtures = {
  neutral: "https://shop.example.com/cart",
  idn: "https://bücher.example/",
  ace: "https://xn--bcher-kva.example/",
  homograph: "https://аpple.example/",
  high: "https://аpple.example/signin",
  wholeScript: "https://орро.example/",
  typo: "https://payapl.example/",
  deceptiveSubdomain: "https://paypal.accounts.example.net/",
  brandDomain: "https://login-microsoft.example/",
  brandedHosting: "https://github-support.github.io/",
  legitimateScripts: [
    "https://παράδειγμα.example/",
    "https://пример.example/",
    "https://例え.テスト/",
    "https://漢字かな.example/",
    "https://हिन्दी.example/",
    "https://العربية.example/",
    "https://한국漢字.example/",
  ],
  withPrivateParts:
    "https://example.org/" + canary + "?code=" + canary + "#" + canary,
  withCredentials: "https://user:" + canary + "@example.org/",
  html: "<img src=https://unsafe.example.net/ onerror=alert(1)>",
};
