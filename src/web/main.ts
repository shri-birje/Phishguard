import { initTheme } from "../ui/theme.ts";

const home = document.querySelector<HTMLElement>("#home-page")!;
const workspace = document.querySelector<HTMLElement>("#workspace")!;
const status = document.querySelector<HTMLElement>("#workspace-status")!;
const menu = document.querySelector<HTMLButtonElement>(".menu-toggle")!;
const navigation = document.querySelector<HTMLElement>("#site-navigation")!;
const toolButtons = [
  ...document.querySelectorAll<HTMLButtonElement>("[data-tool]"),
];
const panes = [...document.querySelectorAll<HTMLElement>(".tool-pane")];
const homepageSections = new Set([
  "tools",
  "how-it-works",
  "about",
  "extension",
]);
const toolLabels = new Map(
  toolButtons.map((button) => [
    button.dataset.tool!,
    button.textContent!.trim(),
  ]),
);

let scanModule: typeof import("./scanner.ts") | undefined;
let toolsModule: typeof import("./tools.ts") | undefined;
let currentRoute = "";
let routeGeneration = 0;
let pendingAddress: { value: string; analyze: boolean } | undefined;

function closeMenu() {
  menu.setAttribute("aria-expanded", "false");
}

function clearWorkspace() {
  scanModule?.resetScanner();
  toolsModule?.clearTools();
}

function showHeading(heading: HTMLElement | null, scroll: "top" | "section") {
  heading?.focus({ preventScroll: true });
  if (scroll === "top") window.scrollTo(0, 0);
  else heading?.scrollIntoView({ block: "start" });
}

async function showRoute(initial = false) {
  const fragment = location.hash.slice(1);
  const requested = fragment.startsWith("inspect-")
    ? fragment.slice(8)
    : fragment;
  const tool = fragment.startsWith("inspect-") && toolLabels.has(requested);
  const route = tool || homepageSections.has(requested) ? requested : "home";
  if (route === currentRoute) return;
  const generation = ++routeGeneration;
  const handoff = route === "url" ? pendingAddress : undefined;
  pendingAddress = undefined;
  if (toolLabels.has(currentRoute)) clearWorkspace();
  currentRoute = route;
  closeMenu();
  for (const link of navigation.querySelectorAll<HTMLElement>("[data-page]")) {
    if (link.dataset.page === route) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  home.hidden = tool;
  workspace.hidden = !tool;
  for (const pane of panes) pane.hidden = true;
  status.hidden = true;
  document.title = tool
    ? toolLabels.get(route) + " | PhishGuard"
    : "PhishGuard | Inspect before you trust";

  if (!tool) {
    if (!initial || route !== "home") {
      const heading =
        route === "home"
          ? home.querySelector<HTMLElement>("h1")
          : (document.getElementById(route)?.querySelector<HTMLElement>("h2") ??
            null);
      showHeading(heading, route === "home" ? "top" : "section");
    }
    return;
  }

  for (const button of toolButtons) {
    button.setAttribute("aria-pressed", String(button.dataset.tool === route));
  }
  if (!scanModule || (route !== "url" && !toolsModule)) {
    status.textContent = "Opening the local inspection tool.";
    status.hidden = false;
  }
  try {
    const [scanner, tools] = await Promise.all([
      scanModule ?? import("./scanner.ts"),
      route === "url" ? toolsModule : (toolsModule ?? import("./tools.ts")),
    ]);
    if (generation !== routeGeneration) return;
    scanModule = scanner;
    toolsModule = tools;
    status.hidden = true;
    const pane = document.getElementById(route + "-tool")!;
    pane.hidden = false;
    if (!initial) showHeading(pane.querySelector("h1"), "top");
    if (handoff) scanner.acceptAddress(handoff.value, handoff.analyze);
  } catch {
    if (generation === routeGeneration) {
      status.textContent =
        "The inspection tool could not open. Refresh and try again.";
      status.hidden = false;
    }
  }
}

function openAddress(value: string, analyze: boolean) {
  pendingAddress = { value, analyze };
  location.hash = "inspect-url";
}

for (const button of toolButtons) {
  button.addEventListener("click", () => {
    location.hash = "inspect-" + button.dataset.tool!;
  });
}
workspace.addEventListener("phishguard-address", (event) => {
  openAddress((event as CustomEvent<string>).detail, false);
});
document.querySelector("#try-example")!.addEventListener("click", () => {
  openAddress("https://paypal.com.accounts.example.org/", true);
});
window.addEventListener("hashchange", () => void showRoute());
window.addEventListener("pagehide", () => {
  pendingAddress = undefined;
  clearWorkspace();
});
document.querySelector(".skip-link")!.addEventListener("click", (event) => {
  event.preventDefault();
  const target = home.hidden
    ? workspace.querySelector<HTMLElement>(".tool-pane:not([hidden]) h1")
    : home.querySelector<HTMLElement>("h1");
  (target ?? document.querySelector<HTMLElement>("#main-content"))?.focus();
});
menu.addEventListener("click", () => {
  menu.setAttribute(
    "aria-expanded",
    String(menu.getAttribute("aria-expanded") !== "true"),
  );
});
navigation.addEventListener("click", (event) => {
  if (event.target instanceof Element && event.target.closest("a")) closeMenu();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
    closeMenu();
    menu.focus();
  }
});
document.addEventListener("click", (event) => {
  if (
    event.target instanceof Node &&
    !navigation.contains(event.target) &&
    !menu.contains(event.target)
  )
    closeMenu();
});

const hero = document.querySelector<HTMLElement>(".hero-visual")!;
let heroInView = false;
function syncHero() {
  hero.classList.toggle("motion-visible", heroInView && !document.hidden);
}
if ("IntersectionObserver" in window) {
  const heroObserver = new IntersectionObserver(
    ([entry]) => {
      heroInView = entry?.isIntersecting ?? false;
      if (heroInView) hero.classList.add("hero-motion");
      syncHero();
    },
    { threshold: 0.06 },
  );
  heroObserver.observe(hero);
  document.addEventListener("visibilitychange", syncHero);

  const reveals = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("section-in");
          reveals.unobserve(entry.target);
        }
      }
    },
    { threshold: 0.08 },
  );
  for (const section of document.querySelectorAll("[data-reveal]"))
    reveals.observe(section);
}
initTheme();
void showRoute(true);
