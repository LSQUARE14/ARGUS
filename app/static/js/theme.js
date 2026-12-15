/* Apply before paint; storage is optional (private/blocked browser contexts). */
(function () {
  "use strict";
  const key = "argus-theme";
  const root = document.documentElement;
  root.classList.add("js");
  let saved = null;
  try { saved = window.localStorage.getItem(key); } catch (_) { /* Use system preference. */ }
  const system = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
  let explicit = saved === "light" || saved === "dark";
  let theme = explicit ? saved : (system && system.matches ? "light" : "dark");

  function apply(next) {
    theme = next;
    root.dataset.theme = next;
    root.style.colorScheme = next;
    const button = document.querySelector(".theme-toggle");
    if (button) {
      const target = next === "dark" ? "light" : "dark";
      button.hidden = false;
      button.setAttribute("aria-label", "Use " + target + " theme");
      button.querySelector("[data-theme-label]").textContent = target === "light" ? "Light theme" : "Dark theme";
    }
  }
  apply(theme);
  document.addEventListener("DOMContentLoaded", function () {
    apply(theme);
    const button = document.querySelector(".theme-toggle");
    if (!button) return;
    button.addEventListener("click", function () {
      explicit = true;
      apply(theme === "dark" ? "light" : "dark");
      try { window.localStorage.setItem(key, theme); } catch (_) { /* Keep session control usable. */ }
      document.dispatchEvent(new CustomEvent("argus:theme-change", { detail: { theme: theme } }));
    });
  });
  if (system && system.addEventListener) {
    system.addEventListener("change", function (event) {
      if (!explicit) {
        apply(event.matches ? "light" : "dark");
        document.dispatchEvent(new CustomEvent("argus:theme-change", { detail: { theme: theme } }));
      }
    });
  }
}());
