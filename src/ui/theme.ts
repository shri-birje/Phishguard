export function initTheme() {
  const root = document.documentElement;
  const system = matchMedia("(prefers-color-scheme: dark)");
  const choices = document.querySelectorAll<HTMLInputElement>(
    '.theme-control input[type="radio"]',
  );

  function syncChoices() {
    const selected = root.dataset.theme ?? (system.matches ? "dark" : "light");
    for (const choice of choices) choice.checked = choice.value === selected;
  }

  syncChoices();
  system.addEventListener("change", syncChoices);
  for (const choice of choices) {
    choice.addEventListener("change", () => {
      root.dataset.theme = choice.value;
    });
  }
}
