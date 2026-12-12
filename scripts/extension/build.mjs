import { build } from "vite";
import { mkdir, writeFile, copyFile } from "node:fs/promises";
import { resolve } from "node:path";
import { execFileSync } from "node:child_process";
export const manifest = {
  manifest_version: 3,
  name: "PhishGuard",
  version: "0.11.0",
  description: "Private local URL analysis with explained security indicators.",
  permissions: ["activeTab"],
  action: {
    default_popup: "popup.html",
    default_title: "PhishGuard",
    default_icon: { 16: "icons/16.png", 32: "icons/32.png" },
  },
  icons: {
    16: "icons/16.png",
    32: "icons/32.png",
    48: "icons/48.png",
    128: "icons/128.png",
  },
  content_security_policy: {
    extension_pages:
      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  },
};
export function buildPopup(outDir, plugins = []) {
  return build({
    plugins,
    configFile: false,
    root: resolve("src/extension"),
    base: "./",
    publicDir: false,
    build: {
      outDir: resolve(outDir),
      rolldownOptions: { input: resolve("src/extension/popup.html") },
      emptyOutDir: true,
      modulePreload: { polyfill: false },
      sourcemap: false,
    },
  });
}
if (import.meta.main) {
  await buildPopup("build/extension");
  await mkdir("build/extension/icons", { recursive: true });
  execFileSync("py", ["-3.12", "-I", "-B", "scripts/extension/icons.py"]);
  await writeFile(
    "build/extension/manifest.json",
    JSON.stringify(manifest, null, 2),
  );
  await copyFile(
    "public/third-party-notices.txt",
    "build/extension/third-party-notices.txt",
  );
}
