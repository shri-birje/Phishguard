import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";
import { preview } from "vite";
import { analyzeUrl } from "../src/engine/index.ts";
import { canary, fixtures } from "./fixtures/urls.mjs";

let server;
let browser;
let origin;
before(async () => {
  server = await preview({
    preview: { host: "127.0.0.1", port: 0, strictPort: true },
  });
  const address = server.httpServer.address();
  assert.ok(address && typeof address === "object");
  origin = "http://127.0.0.1:" + address.port;
  browser = await chromium.launch({
    channel: process.env.PHISHGUARD_BROWSER_CHANNEL ?? "msedge",
    headless: true,
    args: ["--disable-background-networking"],
  });
});
after(async () => {
  try {
    await browser?.close();
  } finally {
    if (server)
      await new Promise((done, reject) =>
        server.httpServer.close((error) => (error ? reject(error) : done())),
      );
  }
});

async function scanner(viewport, callback, path = "/#inspect-url") {
  const context = await browser.newContext({
    viewport,
    serviceWorkers: "block",
    colorScheme: "light",
  });
  const queries = [];
  const consoleEntries = [];
  try {
    await context.route("**/*", async (route) => {
      const requested = route.request().url();
      queries.push(requested);
      const parsed = new URL(requested);
      if (
        parsed.origin !== origin ||
        parsed.search ||
        (parsed.pathname !== "/" && !parsed.pathname.startsWith("/assets/"))
      )
        await route.abort();
      else await route.continue();
    });
    const page = await context.newPage();
    page.on("console", (message) => consoleEntries.push(message.text()));
    page.on("pageerror", (error) => consoleEntries.push(error.message));
    const response = await page.goto(origin + path);
    if (path.includes("#inspect-")) await page.locator("#scanner").waitFor();
    assert.equal(response.status(), 200);
    await callback(page, queries, consoleEntries);
  } finally {
    await context.close();
  }
}

test("keyboard scanning renders verdict, confusable comparison and check states", async () => {
  await scanner({ width: 1280, height: 900 }, async (page) => {
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to main content" });
    assert.equal(
      await skip.evaluate((element) => element === document.activeElement),
      true,
    );
    await skip.press("Enter");
    assert.equal(
      await page
        .locator("#url-tool h1")
        .evaluate((element) => element === document.activeElement),
      true,
    );
    await page.keyboard.press("Tab");
    const input = page.getByRole("textbox", { name: "Web address" });
    assert.equal(
      await input.evaluate((element) => element === document.activeElement),
      true,
    );
    await page.keyboard.insertText(fixtures.high);
    await page.keyboard.press("Enter");
    assert.equal(
      await page
        .getByRole("heading", { name: "High-risk indicators" })
        .isVisible(),
      true,
    );
    assert.match(
      await page.getByRole("status").innerText(),
      /High-risk indicators/,
    );
    assert.match(
      await page
        .getByRole("list", { name: "Confusable character comparison" })
        .innerText(),
      /U\+0430/,
    );
    await page
      .getByText("Analysis coverage and technical details", { exact: true })
      .click();
    assert.deepEqual(
      await page.locator("#checks li > span:first-child").allTextContents(),
      [
        "URL validation",
        "URL structure",
        "Unicode hostname",
        "Brand impersonation",
      ],
    );
    assert.match(
      (await page.locator("#static-reputation").textContent()).replace(
        /\s+/gu,
        " ",
      ),
      /External reputation is not included/u,
    );
    assert.equal(await page.locator("#host-domain").isVisible(), true);
    await page
      .getByText("Full hostname and domain details", { exact: true })
      .click();
    assert.match(
      await page.locator("#host-details").innerText(),
      new RegExp(analyzeUrl(fixtures.high).host.ascii),
    );
    await input.fill("https://paypal.com.accounts.example.org/");
    assert.equal(await page.locator("#result").isHidden(), true);
    await input.press("Enter");
    assert.equal(
      await page.locator("#host-domain strong").innerText(),
      "example.org",
    );
    assert.equal(
      await page.locator("#host-domain .subdomain").innerText(),
      "paypal.com.accounts.",
    );
    for (const [address, domain, feedback] of [
      ["https://example.com/", "example.com", null],
      ["https://example.org/paypal.com/", "example.org", null],
      ["https://xn--bcher-kva.example/", "xn--bcher-kva.example", null],
      ["https://user:password@example.com/", null, /embedded credentials/u],
      ["javascript:alert(1)", null, /Only HTTP and HTTPS/u],
      ["not-a-url", null, /beginning with https/u],
    ]) {
      await input.fill(address);
      await input.press("Enter");
      if (domain)
        assert.equal(
          await page.locator("#host-domain strong").innerText(),
          domain,
        );
      if (feedback) {
        assert.match(
          await page.locator("#input-feedback").innerText(),
          feedback,
        );
        assert.equal(await page.locator("#destination").isHidden(), true);
      }
      if (domain?.startsWith("xn--")) {
        assert.match(
          await page.locator("#hostname-spelling").innerText(),
          /b\u00fccher\.example.*xn--bcher-kva\.example/u,
        );
      }
    }
    await input.fill("https://paypal.com.accounts.example.org/");
    await input.press("Enter");
    assert.match(await page.locator("#placement").innerText(), /paypal\.com/u);
    await input.fill("https://support.paypal.com.microsoft.com.example.org/");
    await input.press("Enter");
    assert.equal(await page.locator("#placement p").count(), 2);
    assert.match(await page.locator("#placement").innerText(), /paypal\.com/u);
    assert.match(
      await page.locator("#placement").innerText(),
      /microsoft\.com/u,
    );
    assert.equal(
      await page.locator("#host-domain .registrable-value").innerText(),
      "example.org",
    );
    assert.equal(
      await page.locator("#result").getAttribute("data-verdict"),
      "no-indicators",
    );
    assert.equal(await page.locator("#reputation-check").count(), 0);
    await page.getByRole("button", { name: "Clear" }).click();
    assert.equal(await input.inputValue(), "");
    assert.equal(await page.locator("#result").isHidden(), true);
    assert.equal(
      await input.evaluate((element) => element === document.activeElement),
      true,
    );
    assert.match(await page.getByRole("status").innerText(), /cleared/);
  });
});

test("injection and confidential input do not create requests, storage, navigation or disclosure", async () => {
  await scanner(
    { width: 1280, height: 900 },
    async (page, queries, consoleEntries) => {
      const requestBaseline = queries.length;
      await page.keyboard.press("Tab");
      await page.keyboard.press("Tab");
      await page.keyboard.press("Tab");
      const input = page.getByRole("textbox", { name: "Web address" });
      const action = page.getByRole("button", { name: "Analyze URL" });
      for (const url of [
        fixtures.withPrivateParts,
        fixtures.withCredentials,
        fixtures.html,
        "javascript:void(0)",
        "https://example.org/" + "x".repeat(2060),
        "https://example.org/%2e%2e/private",
        "https://example.org:8443/",
      ]) {
        await input.fill(url);
        await action.click();
        assert.equal(page.url(), origin + "/#inspect-url");
        assert.ok(
          !(await page.locator("#result").innerText()).includes(canary),
        );
        assert.equal(
          await page.locator("#result a, #result img, #result iframe").count(),
          0,
        );
      }
      assert.equal(
        await page.evaluate(async () =>
          JSON.stringify([
            localStorage.length,
            sessionStorage.length,
            (await indexedDB.databases()).length,
            (await caches.keys()).length,
            document.cookie,
          ]),
        ),
        '[0,0,0,0,""]',
      );
      assert.deepEqual(queries.slice(requestBaseline), []);
      assert.deepEqual(consoleEntries, []);
      await page.reload();
      assert.equal(await input.inputValue(), "");
      assert.equal(await page.locator("#result").isHidden(), true);
    },
  );
});

test("mobile scanner reflows with an IDN result and can switch theme without persisting it", async () => {
  await scanner({ width: 320, height: 740 }, async (page) => {
    const light = page.getByRole("radio", { name: "Light", exact: true });
    const dark = page.getByRole("radio", { name: "Dark", exact: true });
    assert.ok(await light.isChecked());
    await page.emulateMedia({ colorScheme: "dark" });
    await page.waitForFunction(
      () =>
        document.querySelector('input[name="color-theme"][value="dark"]')
          .checked,
    );
    await light.check();
    assert.equal(
      await page.locator("html").getAttribute("data-theme"),
      "light",
    );
    await page.keyboard.press("ArrowRight");
    assert.ok(await dark.isChecked());
    assert.equal(
      await dark.evaluate((el) => el === document.activeElement),
      true,
    );
    assert.equal(await page.locator("html").getAttribute("data-theme"), "dark");
    await page.getByRole("textbox", { name: "Web address" }).fill(fixtures.idn);
    await page.getByRole("button", { name: "Analyze URL" }).click();
    assert.equal(
      await page
        .getByRole("heading", { name: "No suspicious indicators detected" })
        .isVisible(),
      true,
    );
    assert.equal(await page.locator("#host-domain").isVisible(), true);
    await page
      .getByText("Full hostname and domain details", { exact: true })
      .click();
    assert.match(
      await page.locator("#host-details").innerText(),
      /Unicode hostname\s+bücher\.example/,
    );
    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= window.innerWidth,
      ),
      true,
    );
    assert.equal(
      await page.evaluate(() => localStorage.length + sessionStorage.length),
      0,
    );
    await page.emulateMedia({ colorScheme: "light" });
    assert.ok(await dark.isChecked());
    await page.reload();
    assert.ok(await light.isChecked());
  });
});

test("homepage routes, mobile menu, reserved example and browser history stay local", async () => {
  await scanner(
    { width: 375, height: 850 },
    async (page, requests) => {
      await page.emulateMedia({ reducedMotion: "reduce" });
      assert.match(
        await page.locator(".hero h1").innerText(),
        /Inspect before\s+you trust/u,
      );
      assert.equal(await page.locator(".toolkit-grid .tool-card").count(), 4);
      assert.equal(
        await page
          .locator(".shield-object")
          .evaluate((element) => getComputedStyle(element).animationName),
        "none",
      );
      assert.ok(
        !requests.some((url) => /\/(?:engine|tools|worker)-/u.test(url)),
      );
      const menu = page.getByRole("button", { name: "Menu", exact: true });
      await menu.click();
      assert.equal(await menu.getAttribute("aria-expanded"), "true");
      await page.keyboard.press("Escape");
      assert.equal(await menu.getAttribute("aria-expanded"), "false");
      assert.equal(
        await menu.evaluate((element) => element === document.activeElement),
        true,
      );

      await page.getByRole("link", { name: "Explore tools" }).click();
      await page.waitForURL("**/#tools");
      await page.locator('.tool-card[href="#inspect-message"]').click();
      await page.locator("#message-text").fill("Local history fixture");
      await page.goBack();
      await page.waitForURL("**/#tools");
      await page.locator("#tools").waitFor();
      assert.equal(await page.locator("#workspace").isHidden(), true);
      await page.goForward();
      await page.locator("#message-text").waitFor();
      assert.equal(await page.locator("#message-text").inputValue(), "");

      await page.locator(".brand").click();
      await page.waitForURL("**/#home");
      const sample = (
        await page.locator("#example-verdict").innerText()
      ).trim();
      await page.getByRole("button", { name: "Inspect this example" }).click();
      await page.locator("#result").waitFor();
      assert.equal(await page.locator("#verdict").innerText(), sample);
      assert.equal(
        await page.locator("#host-domain strong").innerText(),
        "example.org",
      );
      assert.match(
        await page.locator("#placement").innerText(),
        /paypal\.com/u,
      );
      assert.equal(page.url(), origin + "/#inspect-url");
      assert.equal(await page.locator("#reputation-check").count(), 0);
      assert.equal(
        await page.evaluate(() => localStorage.length + sessionStorage.length),
        0,
      );
      assert.ok(requests.every((url) => new URL(url).origin === origin));
    },
    "/",
  );
});

test("trusted-address comparison stays local, marks meaningful differences and clears across tools", async () => {
  await scanner({ width: 390, height: 844 }, async (page, queries, errors) => {
    const current = page.locator("#url");
    const reference = page.locator("#reference-url");
    await page
      .getByText("Compare with an expected address", { exact: true })
      .click();
    await current.fill(
      "https://p\u0430ypal.example.org./path?token=private-fixture",
    );
    await reference.fill("https://paypal.example.org/");
    const start = queries.length;
    await page.getByRole("button", { name: "Compare addresses" }).click();
    const output = page.locator("#compare-result");
    const shown = await output.innerText();
    assert.match(shown, /Different/);
    assert.match(shown, /U\+0430/);
    assert.match(shown, /Registrable domain/);
    assert.match(shown, /Effective port/);
    assert.doesNotMatch(shown, /private-fixture|\/path/);
    assert.equal(await output.locator("a").count(), 0);
    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= window.innerWidth,
      ),
      true,
    );
    if (process.env.PHISHGUARD_VERIFICATION_OUTPUT) {
      const directory = resolve(
        process.env.PHISHGUARD_VERIFICATION_OUTPUT,
        "core-integration",
      );
      await mkdir(directory, { recursive: true });
      await page
        .locator(".address-compare")
        .screenshot({ path: resolve(directory, "comparison.png") });
    }
    await reference.fill("https://p\u0430ypal.example.org./");
    await page.getByRole("button", { name: "Compare addresses" }).click();
    assert.match(
      await page.locator("#compare-status").innerText(),
      /Same origin/,
    );
    assert.equal(queries.length, start);
    assert.deepEqual(errors, []);
    await page.getByRole("button", { name: "Clear", exact: true }).click();
    assert.equal(await reference.inputValue(), "");
    assert.equal(await output.isHidden(), true);
    await reference.fill("https://example.org/");
    await page.getByRole("button", { name: "QR scanner", exact: true }).click();
    await page.locator("#qr-tool").waitFor();
    assert.equal(await reference.inputValue(), "");
    assert.equal(await output.isHidden(), true);
  });
});
