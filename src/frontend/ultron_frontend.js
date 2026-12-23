/* ULTRON frontend enhancements. Backend bridge names/IDs intentionally stay compatible. */
(() => {
  "use strict";
  if (window.__ultronFrontendInstalled) return;
  window.__ultronFrontendInstalled = true;

  const byId = id => document.getElementById(id);
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function applyBranding() {
    const logo = document.querySelector(".nav-logo");
    if (logo) {
      const dot = logo.querySelector(".dot");
      logo.textContent = "ULTRON";
      if (dot) logo.prepend(dot);
      logo.setAttribute("aria-label", "ULTRON security command centre");
    }
    const toggle = byId("altron-master-toggle");
    if (toggle) {
      toggle.textContent = toggle.getAttribute("aria-pressed") === "true" ? "ULTRON · ON" : "ULTRON · OFF";
      toggle.setAttribute("aria-label", "Toggle ULTRON defence command mode");
    }
    const heroTag = document.querySelector("#tab-overview .hero-tag");
    if (heroTag) heroTag.textContent = "AI-IPDS · INTRUSION DETECTION & PREVENTION";
  }

  function buildSectionNavigation() {
    const shell = document.querySelector("#tab-altron .altron-command-shell");
    const header = shell && shell.querySelector(".altron-header");
    if (!shell || !header || shell.querySelector(".ultron-section-nav")) return;

    const sections = [
      ["SYSTEM", ".altron-command-top"],
      ["CAPABILITIES", ".altron-module-grid"],
      ["BRAIN & CONTROLS", ".altron-command-bottom"],
      ["INCIDENT STREAM", ".altron-wide"],
    ];
    const nav = document.createElement("nav");
    nav.className = "ultron-section-nav";
    nav.setAttribute("aria-label", "ULTRON command centre sections");
    sections.forEach(([label, selector], index) => {
      const target = shell.querySelector(selector);
      if (!target) return;
      if (!target.id) target.id = "ultron-section-" + (index + 1);
      const link = document.createElement("a");
      link.href = "#" + target.id;
      link.textContent = label;
      link.addEventListener("click", event => {
        event.preventDefault();
        target.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "start" });
      });
      nav.appendChild(link);
    });
    header.insertAdjacentElement("afterend", nav);
  }

  function setAccessibleState() {
    const toggle = byId("altron-master-toggle");
    if (toggle) {
      toggle.setAttribute("aria-pressed", document.body.classList.contains("altron-mode") ? "true" : "false");
      toggle.setAttribute("aria-label", "Toggle ULTRON command centre");
    }
    const incidentList = byId("altron-incident-list");
    if (incidentList) {
      incidentList.setAttribute("aria-live", "polite");
      incidentList.setAttribute("aria-relevant", "additions text");
    }
    const taskResult = byId("altron-task-result");
    if (taskResult) taskResult.setAttribute("role", "status");
  }

  function syncBrandingOnModeChange() {
    const observer = new MutationObserver(() => {
      const enabled = document.body.classList.contains("altron-mode");
      const toggle = byId("altron-master-toggle");
      if (toggle) {
        toggle.textContent = enabled ? "ULTRON · ON" : "ULTRON · OFF";
        toggle.setAttribute("aria-pressed", enabled ? "true" : "false");
      }
      document.documentElement.dataset.ultronMode = enabled ? "on" : "off";
    });
    observer.observe(document.body, { attributes: true, attributeFilter: ["class"] });
  }

  function init() {
    applyBranding();
    buildSectionNavigation();
    setAccessibleState();
    syncBrandingOnModeChange();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
})();