/* Theme + navigation chrome. Loaded on every page (defer). */
(function () {
  "use strict";

  var STORAGE_KEY = "stegapp.theme";
  var root = document.documentElement;

  function preferred() {
    try {
      var saved = localStorage.getItem(STORAGE_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch (e) {
      /* storage may be blocked; fall through to the OS preference */
    }
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
      ? "light"
      : "dark";
  }

  function apply(theme) {
    root.setAttribute("data-theme", theme);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "light" ? "#f5f7fa" : "#080a0e");
    var btn = document.getElementById("theme-toggle");
    if (btn) btn.setAttribute("aria-label", theme === "light" ? "Switch to dark theme" : "Switch to light theme");
  }

  // Apply before first paint to avoid a flash of the wrong theme.
  apply(preferred());

  document.addEventListener("DOMContentLoaded", function () {
    apply(root.getAttribute("data-theme") || preferred());

    var toggle = document.getElementById("theme-toggle");
    if (toggle) {
      toggle.addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
        apply(next);
        try {
          localStorage.setItem(STORAGE_KEY, next);
        } catch (e) {
          /* ignore */
        }
      });
    }

    // Mobile navigation
    var navToggle = document.querySelector("[data-nav-toggle]");
    var navList = document.getElementById("nav-menu");
    if (navToggle && navList) {
      navToggle.addEventListener("click", function () {
        var open = navList.classList.toggle("is-open");
        navToggle.setAttribute("aria-expanded", open ? "true" : "false");
      });
      document.addEventListener("click", function (event) {
        if (!navList.classList.contains("is-open")) return;
        if (navList.contains(event.target) || navToggle.contains(event.target)) return;
        navList.classList.remove("is-open");
        navToggle.setAttribute("aria-expanded", "false");
      });
      document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
          navList.classList.remove("is-open");
          navToggle.setAttribute("aria-expanded", "false");
        }
      });
    }
  });
})();
